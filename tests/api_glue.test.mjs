import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { InMemoryTransport } from "@modelcontextprotocol/server";
import {
  assertSafeTargetUrl,
  computeHmacSha256Hex,
  createApiGlueServer,
  EventLedgerStore,
  JsonlAuditLog,
  main,
  redactSecrets,
  SecurityPolicyError,
  verifyWebhookSignature,
  WebhookDispatcher,
} from "../dist/index.js";

function makePolicy(auditLogPath, overrides = {}) {
  return {
    allowDispatch: false,
    allowedHosts: ["hooks.example.com"],
    maxRetries: 2,
    baseBackoffMs: 10,
    maxBackoffMs: 100,
    circuitFailureThreshold: 3,
    circuitCooldownMs: 1000,
    auditLogPath,
    ...overrides,
  };
}

test("HMAC-SHA256 verification enforces valid signatures and replay skew window", () => {
  const secret = "whsec_test_secret_value_12345";
  const body = JSON.stringify({ eventId: "evt-1", eventType: "invoice.paid", source: "stripe", payload: { ok: true } });
  const nowSec = 1_764_000_000;
  const sig = computeHmacSha256Hex(body, secret, nowSec);

  assert.equal(
    verifyWebhookSignature({ rawBody: body, signatureHex: `sha256=${sig}`, secret, timestampSec: nowSec, nowSec }).valid,
    true,
  );
  assert.equal(
    verifyWebhookSignature({ rawBody: `${body} `, signatureHex: sig, secret, timestampSec: nowSec, nowSec }).valid,
    false,
  );
  assert.equal(
    verifyWebhookSignature({ rawBody: body, signatureHex: sig, secret, timestampSec: nowSec - 600, nowSec }).valid,
    false,
  );
  assert.equal(
    verifyWebhookSignature({ rawBody: body, signatureHex: "not-hex", secret }).valid,
    false,
  );
});

test("SSRF and host allowlist policy blocks private IPs, HTTP, and unapproved hosts", () => {
  const blocked = [
    "http://hooks.example.com/webhook",
    "https://127.0.0.1/webhook",
    "https://10.0.0.8/webhook",
    "https://169.254.169.254/latest/meta-data",
    "https://192.168.1.10/webhook",
    "https://[::1]/webhook",
    "https://user:pass@hooks.example.com/webhook",
    "https://evil.example.net/webhook",
  ];
  for (const url of blocked) {
    assert.throws(() => assertSafeTargetUrl(url, ["hooks.example.com"]), SecurityPolicyError);
  }
  const safe = assertSafeTargetUrl("https://hooks.example.com/v1/events", ["hooks.example.com"]);
  assert.equal(safe.hostname, "hooks.example.com");
});

test("redactSecrets scrubs API keys, Bearer tokens, and emails", () => {
  const raw = "Failed for ops@corp.example with sk-1234567890abcdef and Bearer jwt.secret.tok";
  const clean = redactSecrets(raw);
  assert.ok(!clean.includes("sk-1234567890abcdef"));
  assert.ok(!clean.includes("jwt.secret.tok"));
  assert.ok(!clean.includes("ops@corp.example"));
  assert.ok(clean.includes("[REDACTED_KEY]"));
  assert.ok(clean.includes("[REDACTED_EMAIL]"));
});

test("Dry-run default prevents outbound fetch and records redacted JSONL audit", async () => {
  const dir = mkdtempSync(join(tmpdir(), "api-glue-dry-"));
  try {
    const store = new EventLedgerStore(join(dir, "ledger.sqlite"));
    const audit = new JsonlAuditLog(join(dir, "audit.jsonl"), () => new Date("2026-11-25T12:00:00Z"));
    let fetchCalls = 0;
    const dispatcher = new WebhookDispatcher(store, audit, makePolicy(audit.path, { allowDispatch: false }), {
      fetchImpl: async () => {
        fetchCalls += 1;
        return { status: 200, headers: { get: () => null }, text: async () => "ok" };
      },
    });
    const rawBody = JSON.stringify({
      eventId: "evt-dry-1",
      eventType: "order.created",
      source: "shopify",
      payload: { total: "49.99" },
    });
    const res = await dispatcher.ingest({
      rawBody,
      targetUrl: "https://hooks.example.com/v1/ingest",
      actor: "cli",
      apply: true,
    });
    assert.equal(res.status, "dry_run");
    assert.equal(fetchCalls, 0);
    const tail = audit.tail(5);
    assert.equal(tail.length, 1);
    assert.equal(tail[0]?.dryRun, true);
    store.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Idempotency deduplicates repeat eventId, retries 429 Retry-After, and recovers via DLQ replay", async () => {
  const dir = mkdtempSync(join(tmpdir(), "api-glue-retry-"));
  try {
    const store = new EventLedgerStore(join(dir, "ledger.sqlite"));
    const audit = new JsonlAuditLog(join(dir, "audit.jsonl"));
    let now = 1_764_000_000_000;
    const sleeps = [];
    let attemptMode = "flaky";
    let calls = 0;

    const dispatcher = new WebhookDispatcher(
      store,
      audit,
      makePolicy(audit.path, { allowDispatch: true, maxRetries: 2, circuitFailureThreshold: 2 }),
      {
        nowMs: () => now,
        sleepMs: async (ms) => {
          sleeps.push(ms);
          now += ms;
        },
        fetchImpl: async () => {
          calls += 1;
          if (attemptMode === "flaky") {
            if (calls === 1) {
              return { status: 429, headers: { get: (k) => (k === "retry-after" ? "0.05" : null) }, text: async () => "rate limit" };
            }
            if (calls === 2) {
              return { status: 503, headers: { get: () => null }, text: async () => "unavailable" };
            }
            return { status: 202, headers: { get: () => null }, text: async () => "accepted" };
          }
          if (attemptMode === "down") {
            return { status: 500, headers: { get: () => null }, text: async () => "Bearer superSecretToken999 down" };
          }
          return { status: 200, headers: { get: () => null }, text: async () => "recovered" };
        },
      },
    );

    const body1 = JSON.stringify({ eventId: "evt-ok-1", eventType: "invoice.paid", source: "billing", payload: { n: 1 } });
    const r1 = await dispatcher.ingest({ rawBody: body1, targetUrl: "https://hooks.example.com/ingest", actor: "cli", apply: true });
    assert.equal(r1.status, "dispatched");
    assert.equal(r1.attempts, 3);
    assert.equal(sleeps[0], 50);

    const dup = await dispatcher.ingest({ rawBody: body1, targetUrl: "https://hooks.example.com/ingest", actor: "cli", apply: true });
    assert.equal(dup.status, "deduplicated");
    assert.equal(calls, 3);

    attemptMode = "down";
    const body2 = JSON.stringify({ eventId: "evt-fail-1", eventType: "invoice.failed", source: "billing", payload: { n: 2 } });
    const r2 = await dispatcher.ingest({ rawBody: body2, targetUrl: "https://hooks.example.com/ingest", actor: "cli", apply: true });
    assert.equal(r2.status, "dlq");
    assert.equal(store.listDlq(10).length, 1);

    const body3 = JSON.stringify({ eventId: "evt-fail-2", eventType: "invoice.failed", source: "billing", payload: { n: 3 } });
    await dispatcher.ingest({ rawBody: body3, targetUrl: "https://hooks.example.com/ingest", actor: "cli", apply: true });
    assert.equal(dispatcher.breaker.state(now), "OPEN");

    // Circuit open fast-queues without hitting fetchImpl
    const callsBeforeOpen = calls;
    const body4 = JSON.stringify({ eventId: "evt-open-3", eventType: "invoice.failed", source: "billing", payload: { n: 4 } });
    const r4 = await dispatcher.ingest({ rawBody: body4, targetUrl: "https://hooks.example.com/ingest", actor: "cli", apply: true });
    assert.equal(r4.status, "dlq");
    assert.equal(calls, callsBeforeOpen);

    // Advance past circuit cooldown and recover DLQ
    now += 2000;
    attemptMode = "ok";
    const replayed = await dispatcher.replayDlq({ limit: 10, actor: "cli", apply: true });
    assert.equal(replayed.length, 3);
    assert.ok(replayed.every((x) => x.status === "dispatched"));
    assert.equal(store.listDlq(10).length, 0);

    // Ensure secret from upstream 500 was redacted in audit log
    const auditText = audit.tail(20).map((r) => r.detail).join("\n");
    assert.ok(!auditText.includes("superSecretToken999"));
    store.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI main handles verify, dry-run ingest, SSRF denial exit code 3, and audit-tail", async () => {
  const dir = mkdtempSync(join(tmpdir(), "api-glue-cli-"));
  try {
    const payloadPath = join(dir, "event.json");
    const dbPath = join(dir, "ledger.sqlite");
    const auditPath = join(dir, "audit.jsonl");
    const body = JSON.stringify({ eventId: "cli-evt-1", eventType: "sync", source: "crm", payload: { id: 9 } });
    writeFileSync(payloadPath, body, "utf8");

    process.env.TEST_HOOK_SECRET = "cli_secret_value_abc";
    const sig = computeHmacSha256Hex(body, process.env.TEST_HOOK_SECRET);

    const outLines = [];
    const rcVerify = await main(
      ["verify", "--payload", payloadPath, "--signature", sig, "--secret-env", "TEST_HOOK_SECRET", "--audit-log", auditPath],
      { stdout: (l) => outLines.push(l), stderr: () => {} },
    );
    assert.equal(rcVerify, 0);
    assert.equal(JSON.parse(outLines[0]).valid, true);

    const rcBadSig = await main(
      ["verify", "--payload", payloadPath, "--signature", "0".repeat(64), "--secret-env", "TEST_HOOK_SECRET", "--audit-log", auditPath],
      { stdout: (l) => outLines.push(l), stderr: () => {} },
    );
    assert.equal(rcBadSig, 3);

    const rcDry = await main(
      ["ingest", "--db", dbPath, "--payload", payloadPath, "--target", "https://hooks.example.com/ok", "--allow-host", "hooks.example.com", "--audit-log", auditPath],
      { stdout: (l) => outLines.push(l), stderr: () => {} },
    );
    assert.equal(rcDry, 0);
    assert.equal(JSON.parse(outLines[2]).status, "dry_run");

    const rcSsrf = await main(
      ["ingest", "--db", dbPath, "--payload", payloadPath, "--target", "https://127.0.0.1/evil", "--allow-host", "127.0.0.1", "--audit-log", auditPath],
      { stdout: (l) => outLines.push(l), stderr: () => {} },
    );
    assert.equal(rcSsrf, 3);
    assert.equal(JSON.parse(outLines[3]).status, "denied");
  } finally {
    delete process.env.TEST_HOOK_SECRET;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("MCP v2 server exposes annotated tools over InMemoryTransport and enforces guardrails", async () => {
  const dir = mkdtempSync(join(tmpdir(), "api-glue-mcp-"));
  try {
    const store = new EventLedgerStore(join(dir, "ledger.sqlite"));
    const audit = new JsonlAuditLog(join(dir, "audit.jsonl"));
    const server = createApiGlueServer({
      store,
      audit,
      policy: makePolicy(audit.path, { allowDispatch: false }),
    });

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const responses = new Map();
    clientTransport.onmessage = (msg) => {
      if ("id" in msg && msg.id !== undefined) {
        responses.set(msg.id, msg);
      }
    };
    await server.connect(serverTransport);
    await clientTransport.start();

    await clientTransport.send({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "test", version: "1.0.0" } },
    });
    await clientTransport.send({ jsonrpc: "2.0", method: "notifications/initialized" });
    await clientTransport.send({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });

    const evtBody = JSON.stringify({ eventId: "mcp-evt-1", eventType: "ping", source: "test", payload: { a: 1 } });
    await clientTransport.send({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "ingest_event",
        arguments: { rawBody: evtBody, targetUrl: "https://hooks.example.com/hook", apply: false },
      },
    });
    await clientTransport.send({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "ingest_event",
        arguments: { rawBody: evtBody, targetUrl: "https://10.0.0.1/ssrf", apply: true },
      },
    });
    await clientTransport.send({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "audit_tail", arguments: { n: 10 } },
    });

    for (let i = 0; i < 40 && responses.size < 5; i += 1) {
      await new Promise((r) => setTimeout(r, 10));
    }

    const listTools = responses.get(2)?.result?.tools ?? [];
    assert.deepEqual(
      listTools.map((t) => t.name).sort(),
      ["audit_tail", "ingest_event", "list_dlq", "verify_webhook_signature"],
    );
    assert.equal(listTools.find((t) => t.name === "audit_tail")?.annotations?.readOnlyHint, true);

    assert.equal(responses.get(3)?.result?.structuredContent?.status, "dry_run");
    assert.equal(responses.get(4)?.result?.isError, true);
    assert.equal(responses.get(4)?.result?.structuredContent?.status, "denied");
    assert.ok((responses.get(5)?.result?.structuredContent?.count ?? 0) >= 2);

    await clientTransport.close();
    await serverTransport.close();
    store.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Local stdio subprocess smoke test produces clean JSON-RPC stdout with zero pollution", async () => {
  const dir = mkdtempSync(join(tmpdir(), "api-glue-stdio-"));
  try {
    const dbPath = join(dir, "ledger.sqlite");
    const auditPath = join(dir, "audit.jsonl");
    const child = spawn(
      process.execPath,
      ["--no-warnings", "dist/cli.js", "serve", "--db", dbPath, "--audit-log", auditPath],
      { cwd: join(import.meta.dirname, ".."), stdio: ["pipe", "pipe", "pipe"] },
    );

    let stdoutBuf = "";
    let stderrBuf = "";
    child.stdout.on("data", (chunk) => {
      stdoutBuf += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk) => {
      stderrBuf += chunk.toString("utf8");
    });

    const initMsg = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "smoke", version: "1.0.0" } },
    });
    const listMsg = JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });

    child.stdin.write(`${initMsg}\n${listMsg}\n`);
    await new Promise((resolve) => {
      const timer = setInterval(() => {
        const lines = stdoutBuf.trim().split("\n").filter(Boolean);
        if (lines.length >= 2) {
          clearInterval(timer);
          resolve();
        }
      }, 15);
      setTimeout(() => {
        clearInterval(timer);
        resolve();
      }, 3000);
    });
    child.stdin.end();
    await new Promise((resolve) => child.on("close", resolve));

    const lines = stdoutBuf.trim().split("\n").filter(Boolean);
    assert.equal(lines.length, 2, `Expected 2 pure JSON-RPC lines, stderr=${stderrBuf}`);
    const parsed1 = JSON.parse(lines[0]);
    const parsed2 = JSON.parse(lines[1]);
    assert.equal(parsed1.id, 1);
    assert.equal(parsed2.id, 2);
    assert.equal(parsed2.result.tools.length, 4);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

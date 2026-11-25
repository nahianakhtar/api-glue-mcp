#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { JsonlAuditLog } from "./audit.js";
import type { FetchLike } from "./dispatcher.js";
import { WebhookDispatcher } from "./dispatcher.js";
import { verifyWebhookSignature } from "./security.js";
import { runStdioServer } from "./server.js";
import { EventLedgerStore } from "./store.js";
import type { DispatchPolicy } from "./types.js";

function parseFlags(argv: string[]): { positional: string[]; flags: Map<string, string[]> } {
  const positional: string[] = [];
  const flags = new Map<string, string[]>();
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? "";
    if (!arg.startsWith("--")) {
      positional.push(arg);
      continue;
    }
    const key = arg.slice(2);
    const next = argv[i + 1];
    if (next !== undefined && !next.startsWith("--")) {
      const arr = flags.get(key) ?? [];
      arr.push(next);
      flags.set(key, arr);
      i += 1;
    } else {
      const arr = flags.get(key) ?? [];
      arr.push("true");
      flags.set(key, arr);
    }
  }
  return { positional, flags };
}

function getFlag(flags: Map<string, string[]>, key: string): string | undefined {
  const vals = flags.get(key);
  return vals?.[vals.length - 1];
}

function hasFlag(flags: Map<string, string[]>, key: string): boolean {
  return flags.has(key);
}

function buildPolicy(flags: Map<string, string[]>): DispatchPolicy {
  const allowHosts = flags.get("allow-host") ?? [];
  const envHosts = (process.env.API_GLUE_ALLOW_HOSTS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return {
    allowDispatch: hasFlag(flags, "allow-dispatch") || process.env.API_GLUE_ALLOW_DISPATCH === "1",
    allowedHosts: [...allowHosts, ...envHosts],
    maxRetries: Number(getFlag(flags, "max-retries") ?? "2"),
    baseBackoffMs: Number(getFlag(flags, "base-backoff-ms") ?? "100"),
    maxBackoffMs: Number(getFlag(flags, "max-backoff-ms") ?? "2000"),
    circuitFailureThreshold: 3,
    circuitCooldownMs: 30_000,
    auditLogPath: getFlag(flags, "audit-log") ?? process.env.API_GLUE_AUDIT_LOG ?? "./.api-glue/audit.jsonl",
  };
}

export async function main(
  argv: string[] = process.argv.slice(2),
  io?: {
    stdout?: (line: string) => void;
    stderr?: (line: string) => void;
    fetchImpl?: FetchLike;
    sleepMs?: (ms: number) => Promise<void>;
    nowMs?: () => number;
  },
): Promise<number> {
  const out = io?.stdout ?? ((s: string) => process.stdout.write(`${s}\n`));
  const errOut = io?.stderr ?? ((s: string) => process.stderr.write(`${s}\n`));

  const { positional, flags } = parseFlags(argv);
  const cmd = positional[0];
  if (!cmd || cmd === "help" || hasFlag(flags, "help")) {
    out(
      "Usage: api-glue <verify|ingest|replay-dlq|audit-tail|serve> [flags]\n" +
        "  verify     --payload FILE --signature HEX [--secret-env WEBHOOK_SECRET] [--timestamp SEC]\n" +
        "  ingest     --db PATH --payload FILE --target URL [--allow-host HOST] [--allow-dispatch] [--apply] [--audit-log PATH]\n" +
        "  replay-dlq --db PATH [--limit N] [--allow-host HOST] [--allow-dispatch] [--apply] [--audit-log PATH]\n" +
        "  audit-tail [--audit-log PATH] [--n 20]\n" +
        "  serve      --db PATH [--allow-host HOST] [--allow-dispatch] [--audit-log PATH]",
    );
    return 0;
  }

  const policy = buildPolicy(flags);
  const audit = new JsonlAuditLog(policy.auditLogPath);

  if (cmd === "verify") {
    const payloadPath = getFlag(flags, "payload");
    const sig = getFlag(flags, "signature");
    const secretEnv = getFlag(flags, "secret-env") ?? "WEBHOOK_SECRET";
    const tsRaw = getFlag(flags, "timestamp");
    if (!payloadPath || !sig) {
      errOut("verify requires --payload and --signature");
      return 2;
    }
    const rawBody = readFileSync(payloadPath, "utf8");
    const secret = process.env[secretEnv] ?? "";
    const res = verifyWebhookSignature({
      rawBody,
      signatureHex: sig,
      secret,
      timestampSec: tsRaw ? Number(tsRaw) : undefined,
      nowSec: io?.nowMs ? Math.floor(io.nowMs() / 1000) : undefined,
    });
    audit.append({
      actor: "cli",
      action: "verify",
      mode: "read",
      dryRun: false,
      outcome: res.valid ? "ok" : "denied",
      detail: res.reason,
    });
    out(JSON.stringify({ valid: res.valid, reason: res.reason }));
    return res.valid ? 0 : 3;
  }

  if (cmd === "audit-tail") {
    const n = Number(getFlag(flags, "n") ?? "20");
    out(JSON.stringify(audit.tail(n)));
    return 0;
  }

  const dbPath = getFlag(flags, "db") ?? "./.api-glue/ledger.sqlite";
  const store = new EventLedgerStore(dbPath);

  try {
    if (cmd === "serve") {
      await runStdioServer({
        store,
        audit,
        policy,
        fetchImpl: io?.fetchImpl,
        sleepMs: io?.sleepMs,
        nowMs: io?.nowMs,
      });
      return 0;
    }

    const dispatcher = new WebhookDispatcher(store, audit, policy, {
      fetchImpl: io?.fetchImpl,
      sleepMs: io?.sleepMs,
      nowMs: io?.nowMs,
    });

    if (cmd === "ingest") {
      const payloadPath = getFlag(flags, "payload");
      const targetUrl = getFlag(flags, "target");
      if (!payloadPath || !targetUrl) {
        errOut("ingest requires --payload and --target");
        return 2;
      }
      const rawBody = readFileSync(payloadPath, "utf8");
      const sig = getFlag(flags, "signature");
      const secretEnv = getFlag(flags, "secret-env");
      const tsRaw = getFlag(flags, "timestamp");
      const res = await dispatcher.ingest({
        rawBody,
        targetUrl,
        actor: "cli",
        apply: hasFlag(flags, "apply"),
        signatureHex: sig,
        secret: secretEnv ? (process.env[secretEnv] ?? "") : undefined,
        timestampSec: tsRaw ? Number(tsRaw) : undefined,
      });
      out(JSON.stringify(res));
      if (res.status === "denied") return 3;
      if (res.status === "dlq") return 1;
      return 0;
    }

    if (cmd === "replay-dlq") {
      const limit = Number(getFlag(flags, "limit") ?? "20");
      const res = await dispatcher.replayDlq({
        limit,
        actor: "cli",
        apply: hasFlag(flags, "apply"),
      });
      out(JSON.stringify(res));
      return res.some((r) => r.status === "denied") ? 3 : 0;
    }

    errOut(`Unknown command: ${cmd}`);
    return 2;
  } finally {
    if (cmd !== "serve") {
      store.close();
    }
  }
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  (process.argv[1].endsWith("/cli.js") || process.argv[1].endsWith("\\cli.js"));

if (isEntrypoint) {
  main().then(
    (code) => {
      if (code !== 0) process.exitCode = code;
    },
    (err) => {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 1;
    },
  );
}

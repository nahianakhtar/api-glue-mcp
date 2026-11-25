import { McpServer } from "@modelcontextprotocol/server";
import { StdioServerTransport } from "@modelcontextprotocol/server/stdio";
import { z } from "zod";
import { JsonlAuditLog } from "./audit.js";
import type { FetchLike } from "./dispatcher.js";
import { WebhookDispatcher } from "./dispatcher.js";
import { verifyWebhookSignature } from "./security.js";
import { EventLedgerStore } from "./store.js";
import type { DispatchPolicy } from "./types.js";

export interface ServerDeps {
  store: EventLedgerStore;
  audit: JsonlAuditLog;
  policy: DispatchPolicy;
  fetchImpl?: FetchLike;
  nowMs?: () => number;
  sleepMs?: (ms: number) => Promise<void>;
}

export function createApiGlueServer(deps: ServerDeps): McpServer {
  const dispatcher = new WebhookDispatcher(deps.store, deps.audit, deps.policy, {
    fetchImpl: deps.fetchImpl,
    nowMs: deps.nowMs,
    sleepMs: deps.sleepMs,
  });

  const server = new McpServer(
    {
      name: "api-glue-mcp",
      version: "1.0.0",
    },
    {
      capabilities: {
        tools: {},
      },
    },
  );

  server.registerTool(
    "verify_webhook_signature",
    {
      title: "Verify Webhook HMAC-SHA256 Signature",
      description:
        "Verify a raw webhook payload against a hex HMAC-SHA256 signature and optional replay timestamp window using a secret read from environment.",
      inputSchema: z.object({
        rawBody: z.string().min(1),
        signatureHex: z.string().min(1),
        secretEnv: z.string().min(1).default("WEBHOOK_SECRET"),
        timestampSec: z.number().int().positive().optional(),
        maxSkewSec: z.number().int().positive().max(3600).default(300),
      }),
      outputSchema: z.object({
        valid: z.boolean(),
        reason: z.string(),
      }),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ rawBody, signatureHex, secretEnv, timestampSec, maxSkewSec }) => {
      const secret = process.env[secretEnv] ?? "";
      const res = verifyWebhookSignature({
        rawBody,
        signatureHex,
        secret,
        timestampSec,
        maxSkewSec,
      });
      deps.audit.append({
        actor: "mcp",
        action: "verify_webhook_signature",
        mode: "read",
        dryRun: false,
        outcome: res.valid ? "ok" : "denied",
        detail: res.reason,
      });
      const out = { valid: res.valid, reason: res.reason };
      return {
        content: [{ type: "text" as const, text: JSON.stringify(out) }],
        structuredContent: out,
        isError: !res.valid,
      };
    },
  );

  server.registerTool(
    "ingest_event",
    {
      title: "Ingest & Dispatch Webhook Event",
      description:
        "Validate webhook JSON schema, enforce SSRF & host allowlists, deduplicate via SQLite WAL, and preview (dry-run by default) or dispatch with bounded retries.",
      inputSchema: z.object({
        rawBody: z.string().min(1),
        targetUrl: z.string().url(),
        apply: z.boolean().default(false),
        signatureHex: z.string().optional(),
        secretEnv: z.string().optional(),
        timestampSec: z.number().int().positive().optional(),
      }),
      outputSchema: z.object({
        status: z.enum(["dispatched", "deduplicated", "dry_run", "dlq", "denied"]),
        eventId: z.string(),
        payloadSha256: z.string(),
        targetUrl: z.string(),
        attempts: z.number().int().nonnegative(),
        httpStatus: z.number().int().nullable(),
        detail: z.string(),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ rawBody, targetUrl, apply, signatureHex, secretEnv, timestampSec }) => {
      const secret = secretEnv ? (process.env[secretEnv] ?? "") : undefined;
      try {
        const res = await dispatcher.ingest({
          rawBody,
          targetUrl,
          actor: "mcp",
          apply,
          signatureHex,
          secret,
          timestampSec,
        });
        const structured: Record<string, unknown> = { ...res };
        return {
          content: [{ type: "text" as const, text: JSON.stringify(res) }],
          structuredContent: structured,
          isError: res.status === "denied",
        };
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        return {
          content: [{ type: "text" as const, text: message }],
          isError: true,
        };
      }
    },
  );

  server.registerTool(
    "list_dlq",
    {
      title: "List Dead-Letter Queue Events",
      description: "Inspect failed webhook events queued in the SQLite Dead-Letter Queue.",
      inputSchema: z.object({
        limit: z.number().int().min(1).max(200).default(20),
      }),
      outputSchema: z.object({
        count: z.number().int().nonnegative(),
        entries: z.array(
          z.object({
            eventId: z.string(),
            targetUrl: z.string(),
            attempts: z.number().int(),
            lastStatus: z.number().int().nullable(),
            lastError: z.string(),
            nextRetryAtMs: z.number().int(),
          }),
        ),
      }),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ limit }) => {
      const rows = deps.store.listDlq(limit).map((r) => ({
        eventId: r.eventId,
        targetUrl: r.targetUrl,
        attempts: r.attempts,
        lastStatus: r.lastStatus,
        lastError: r.lastError,
        nextRetryAtMs: r.nextRetryAtMs,
      }));
      deps.audit.append({
        actor: "mcp",
        action: "list_dlq",
        mode: "read",
        dryRun: false,
        outcome: "ok",
        detail: `Listed ${rows.length} DLQ entry(ies)`,
      });
      const out = { count: rows.length, entries: rows };
      return {
        content: [{ type: "text" as const, text: JSON.stringify(out) }],
        structuredContent: out,
      };
    },
  );

  server.registerTool(
    "audit_tail",
    {
      title: "Read JSONL Audit Log Tail",
      description: "Return the most recent redacted JSONL audit records without exposing secrets.",
      inputSchema: z.object({
        n: z.number().int().min(1).max(200).default(20),
      }),
      outputSchema: z.object({
        count: z.number().int().nonnegative(),
        records: z.array(z.record(z.string(), z.unknown())),
      }),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ n }) => {
      const records = deps.audit.tail(n);
      const out = {
        count: records.length,
        records: records.map((r) => ({ ...r })),
      };
      return {
        content: [{ type: "text" as const, text: JSON.stringify(out) }],
        structuredContent: out,
      };
    },
  );

  return server;
}

export async function runStdioServer(deps: ServerDeps): Promise<void> {
  const server = createApiGlueServer(deps);
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

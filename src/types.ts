import { z } from "zod";

export const WebhookEnvelopeSchema = z.object({
  eventId: z.string().min(1).max(128),
  eventType: z.string().min(1).max(128),
  source: z.string().min(1).max(128),
  occurredAt: z.string().min(1).max(64).optional(),
  payload: z.record(z.string(), z.unknown()),
});

export type WebhookEnvelope = z.infer<typeof WebhookEnvelopeSchema>;

export interface DispatchPolicy {
  allowDispatch: boolean;
  allowedHosts: string[];
  maxRetries: number;
  baseBackoffMs: number;
  maxBackoffMs: number;
  circuitFailureThreshold: number;
  circuitCooldownMs: number;
  auditLogPath: string;
}

export interface AuditRecord {
  ts: string;
  actor: "cli" | "mcp";
  action: string;
  mode: "read" | "write";
  dryRun: boolean;
  eventId?: string;
  targetHost?: string;
  payloadSha256?: string;
  outcome: "ok" | "deduplicated" | "denied" | "dlq" | "error";
  detail: string;
}

export interface DlqEntry {
  eventId: string;
  targetUrl: string;
  payloadJson: string;
  payloadSha256: string;
  attempts: number;
  lastStatus: number | null;
  lastError: string;
  nextRetryAtMs: number;
  createdAt: string;
  updatedAt: string;
}

export interface IngestResult {
  status: "dispatched" | "deduplicated" | "dry_run" | "dlq" | "denied";
  eventId: string;
  payloadSha256: string;
  targetUrl: string;
  attempts: number;
  httpStatus: number | null;
  detail: string;
}

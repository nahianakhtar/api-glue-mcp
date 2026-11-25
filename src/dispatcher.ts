import type { JsonlAuditLog } from "./audit.js";
import { assertSafeTargetUrl, redactSecrets, sha256Hex, verifyWebhookSignature } from "./security.js";
import type { EventLedgerStore } from "./store.js";
import { type DispatchPolicy, type IngestResult, WebhookEnvelopeSchema } from "./types.js";

export type FetchLike = (
  input: string | URL,
  init?: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
  },
) => Promise<{ status: number; headers: { get(name: string): string | null }; text(): Promise<string> }>;

export class CircuitBreaker {
  private failures = 0;
  private openedAtMs: number | null = null;

  constructor(
    private readonly failureThreshold: number,
    private readonly cooldownMs: number,
  ) {}

  state(nowMs: number): "CLOSED" | "OPEN" | "HALF_OPEN" {
    if (this.openedAtMs === null) return "CLOSED";
    if (nowMs - this.openedAtMs >= this.cooldownMs) return "HALF_OPEN";
    return "OPEN";
  }

  canExecute(nowMs: number): boolean {
    return this.state(nowMs) !== "OPEN";
  }

  recordSuccess(): void {
    this.failures = 0;
    this.openedAtMs = null;
  }

  recordFailure(nowMs: number): void {
    this.failures += 1;
    if (this.failures >= this.failureThreshold) {
      this.openedAtMs = nowMs;
    }
  }
}

function parseRetryAfterMs(headerVal: string | null, maxBackoffMs: number): number | null {
  if (!headerVal) return null;
  const secs = Number(headerVal.trim());
  if (!Number.isFinite(secs) || secs < 0) return null;
  return Math.min(maxBackoffMs, Math.round(secs * 1000));
}

function computeBackoffMs(attemptIndex: number, baseMs: number, maxMs: number, seedHex: string): number {
  const exp = Math.min(maxMs, baseMs * 2 ** attemptIndex);
  const jitterByte = Number.parseInt(seedHex.slice(0, 2) || "0", 16);
  const jitter = Math.round((jitterByte / 255) * Math.min(50, exp * 0.2));
  return Math.min(maxMs, exp + jitter);
}

export class WebhookDispatcher {
  readonly breaker: CircuitBreaker;
  private readonly fetchImpl: FetchLike;
  private readonly nowMs: () => number;
  private readonly sleepMs: (ms: number) => Promise<void>;

  constructor(
    private readonly store: EventLedgerStore,
    private readonly audit: JsonlAuditLog,
    private readonly policy: DispatchPolicy,
    deps?: {
      fetchImpl?: FetchLike;
      nowMs?: () => number;
      sleepMs?: (ms: number) => Promise<void>;
    },
  ) {
    this.breaker = new CircuitBreaker(policy.circuitFailureThreshold, policy.circuitCooldownMs);
    this.fetchImpl = deps?.fetchImpl ?? (globalThis.fetch as unknown as FetchLike);
    this.nowMs = deps?.nowMs ?? (() => Date.now());
    this.sleepMs = deps?.sleepMs ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  }

  async ingest(params: {
    rawBody: string;
    targetUrl: string;
    actor: "cli" | "mcp";
    apply?: boolean;
    signatureHex?: string;
    secret?: string;
    timestampSec?: number;
  }): Promise<IngestResult> {
    const payloadSha256 = sha256Hex(params.rawBody);

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(params.rawBody);
    } catch {
      this.audit.append({
        actor: params.actor,
        action: "ingest_event",
        mode: "write",
        dryRun: !(this.policy.allowDispatch && params.apply),
        payloadSha256,
        outcome: "error",
        detail: "Invalid JSON payload",
      });
      throw new Error("Invalid JSON webhook payload");
    }

    const envelopeResult = WebhookEnvelopeSchema.safeParse(parsedJson);
    if (!envelopeResult.success) {
      const msg = envelopeResult.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ");
      this.audit.append({
        actor: params.actor,
        action: "ingest_event",
        mode: "write",
        dryRun: !(this.policy.allowDispatch && params.apply),
        payloadSha256,
        outcome: "error",
        detail: `Schema validation failed: ${msg}`,
      });
      throw new Error(`Webhook envelope validation failed: ${msg}`);
    }
    const envelope = envelopeResult.data;

    if (params.signatureHex !== undefined || params.secret !== undefined) {
      const sigCheck = verifyWebhookSignature({
        rawBody: params.rawBody,
        signatureHex: params.signatureHex ?? "",
        secret: params.secret ?? "",
        timestampSec: params.timestampSec,
        nowSec: Math.floor(this.nowMs() / 1000),
      });
      if (!sigCheck.valid) {
        this.audit.append({
          actor: params.actor,
          action: "ingest_event",
          mode: "write",
          dryRun: true,
          eventId: envelope.eventId,
          payloadSha256,
          outcome: "denied",
          detail: sigCheck.reason,
        });
        return {
          status: "denied",
          eventId: envelope.eventId,
          payloadSha256,
          targetUrl: params.targetUrl,
          attempts: 0,
          httpStatus: null,
          detail: sigCheck.reason,
        };
      }
    }

    let safeUrl: URL;
    try {
      safeUrl = assertSafeTargetUrl(params.targetUrl, this.policy.allowedHosts);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.audit.append({
        actor: params.actor,
        action: "ingest_event",
        mode: "write",
        dryRun: true,
        eventId: envelope.eventId,
        payloadSha256,
        outcome: "denied",
        detail: msg,
      });
      return {
        status: "denied",
        eventId: envelope.eventId,
        payloadSha256,
        targetUrl: params.targetUrl,
        attempts: 0,
        httpStatus: null,
        detail: msg,
      };
    }

    const existing = this.store.hasProcessed(envelope.eventId);
    if (existing) {
      this.audit.append({
        actor: params.actor,
        action: "ingest_event",
        mode: "read",
        dryRun: false,
        eventId: envelope.eventId,
        targetHost: safeUrl.hostname,
        payloadSha256,
        outcome: "deduplicated",
        detail: `Idempotency hit (${existing.status})`,
      });
      return {
        status: "deduplicated",
        eventId: envelope.eventId,
        payloadSha256,
        targetUrl: safeUrl.toString(),
        attempts: 0,
        httpStatus: null,
        detail: "Event already processed (idempotent skip)",
      };
    }

    if (!(this.policy.allowDispatch && params.apply)) {
      const reason = !this.policy.allowDispatch
        ? "Dry-run: policy allowDispatch is false (--allow-dispatch required)"
        : "Dry-run: apply=true required to perform outbound dispatch";
      this.audit.append({
        actor: params.actor,
        action: "ingest_event",
        mode: "write",
        dryRun: true,
        eventId: envelope.eventId,
        targetHost: safeUrl.hostname,
        payloadSha256,
        outcome: "ok",
        detail: reason,
      });
      return {
        status: "dry_run",
        eventId: envelope.eventId,
        payloadSha256,
        targetUrl: safeUrl.toString(),
        attempts: 0,
        httpStatus: null,
        detail: reason,
      };
    }

    return this.dispatchWithRetries({
      eventId: envelope.eventId,
      rawBody: params.rawBody,
      payloadSha256,
      targetUrl: safeUrl,
      actor: params.actor,
      action: "ingest_event",
    });
  }

  async replayDlq(params: {
    limit?: number;
    actor: "cli" | "mcp";
    apply?: boolean;
  }): Promise<IngestResult[]> {
    const now = this.nowMs();
    const entries = this.store.listDlq(params.limit ?? 20);
    const results: IngestResult[] = [];
    for (const entry of entries) {
      if (entry.nextRetryAtMs > now) {
        continue;
      }
      let safeUrl: URL;
      try {
        safeUrl = assertSafeTargetUrl(entry.targetUrl, this.policy.allowedHosts);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        this.audit.append({
          actor: params.actor,
          action: "replay_dlq",
          mode: "write",
          dryRun: true,
          eventId: entry.eventId,
          payloadSha256: entry.payloadSha256,
          outcome: "denied",
          detail: msg,
        });
        results.push({
          status: "denied",
          eventId: entry.eventId,
          payloadSha256: entry.payloadSha256,
          targetUrl: entry.targetUrl,
          attempts: 0,
          httpStatus: null,
          detail: msg,
        });
        continue;
      }
      if (!(this.policy.allowDispatch && params.apply)) {
        this.audit.append({
          actor: params.actor,
          action: "replay_dlq",
          mode: "write",
          dryRun: true,
          eventId: entry.eventId,
          targetHost: safeUrl.hostname,
          payloadSha256: entry.payloadSha256,
          outcome: "ok",
          detail: "Dry-run: apply=true and allowDispatch=true required for DLQ replay",
        });
        results.push({
          status: "dry_run",
          eventId: entry.eventId,
          payloadSha256: entry.payloadSha256,
          targetUrl: safeUrl.toString(),
          attempts: 0,
          httpStatus: null,
          detail: "Dry-run DLQ replay preview",
        });
        continue;
      }
      results.push(
        await this.dispatchWithRetries({
          eventId: entry.eventId,
          rawBody: entry.payloadJson,
          payloadSha256: entry.payloadSha256,
          targetUrl: safeUrl,
          actor: params.actor,
          action: "replay_dlq",
        }),
      );
    }
    return results;
  }

  private async dispatchWithRetries(params: {
    eventId: string;
    rawBody: string;
    payloadSha256: string;
    targetUrl: URL;
    actor: "cli" | "mcp";
    action: string;
  }): Promise<IngestResult> {
    const now = this.nowMs();
    const nowIso = new Date(now).toISOString();

    if (!this.breaker.canExecute(now)) {
      this.store.enqueueDlq(
        {
          eventId: params.eventId,
          targetUrl: params.targetUrl.toString(),
          payloadJson: params.rawBody,
          payloadSha256: params.payloadSha256,
          attempts: 0,
          lastStatus: null,
          lastError: "Circuit breaker OPEN",
          nextRetryAtMs: now + this.policy.circuitCooldownMs,
        },
        nowIso,
      );
      this.audit.append({
        actor: params.actor,
        action: params.action,
        mode: "write",
        dryRun: false,
        eventId: params.eventId,
        targetHost: params.targetUrl.hostname,
        payloadSha256: params.payloadSha256,
        outcome: "dlq",
        detail: "Circuit breaker OPEN; queued to DLQ",
      });
      return {
        status: "dlq",
        eventId: params.eventId,
        payloadSha256: params.payloadSha256,
        targetUrl: params.targetUrl.toString(),
        attempts: 0,
        httpStatus: null,
        detail: "Circuit breaker OPEN; queued to DLQ",
      };
    }

    let attempts = 0;
    let lastStatus: number | null = null;
    let lastError = "Unknown dispatch error";

    for (let idx = 0; idx <= this.policy.maxRetries; idx += 1) {
      attempts += 1;
      try {
        const resp = await this.fetchImpl(params.targetUrl.toString(), {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Idempotency-Key": params.eventId,
            "X-Payload-Sha256": params.payloadSha256,
          },
          body: params.rawBody,
        });
        lastStatus = resp.status;
        if (resp.status >= 200 && resp.status < 300) {
          this.breaker.recordSuccess();
          const doneIso = new Date(this.nowMs()).toISOString();
          this.store.markProcessed({
            eventId: params.eventId,
            payloadSha256: params.payloadSha256,
            targetUrl: params.targetUrl.toString(),
            status: "dispatched",
            httpStatus: resp.status,
            nowIso: doneIso,
          });
          this.audit.append({
            actor: params.actor,
            action: params.action,
            mode: "write",
            dryRun: false,
            eventId: params.eventId,
            targetHost: params.targetUrl.hostname,
            payloadSha256: params.payloadSha256,
            outcome: "ok",
            detail: `Dispatched HTTP ${resp.status} in ${attempts} attempt(s)`,
          });
          return {
            status: "dispatched",
            eventId: params.eventId,
            payloadSha256: params.payloadSha256,
            targetUrl: params.targetUrl.toString(),
            attempts,
            httpStatus: resp.status,
            detail: `HTTP ${resp.status}`,
          };
        }

        const errText = redactSecrets((await resp.text()).slice(0, 160));
        lastError = `HTTP ${resp.status}: ${errText || "upstream rejected"}`;
        const retryable = resp.status === 429 || resp.status === 408 || resp.status >= 500;
        if (!retryable || idx === this.policy.maxRetries) {
          break;
        }
        const retryAfter = parseRetryAfterMs(resp.headers.get("retry-after"), this.policy.maxBackoffMs);
        const delay =
          retryAfter ??
          computeBackoffMs(idx, this.policy.baseBackoffMs, this.policy.maxBackoffMs, params.payloadSha256);
        await this.sleepMs(delay);
      } catch (err) {
        lastError = redactSecrets(err instanceof Error ? err.message : String(err));
        if (idx === this.policy.maxRetries) {
          break;
        }
        const delay = computeBackoffMs(idx, this.policy.baseBackoffMs, this.policy.maxBackoffMs, params.payloadSha256);
        await this.sleepMs(delay);
      }
    }

    const failNow = this.nowMs();
    this.breaker.recordFailure(failNow);
    this.store.enqueueDlq(
      {
        eventId: params.eventId,
        targetUrl: params.targetUrl.toString(),
        payloadJson: params.rawBody,
        payloadSha256: params.payloadSha256,
        attempts,
        lastStatus,
        lastError,
        nextRetryAtMs: failNow + this.policy.baseBackoffMs,
      },
      new Date(failNow).toISOString(),
    );
    this.audit.append({
      actor: params.actor,
      action: params.action,
      mode: "write",
      dryRun: false,
      eventId: params.eventId,
      targetHost: params.targetUrl.hostname,
      payloadSha256: params.payloadSha256,
      outcome: "dlq",
      detail: `Queued to DLQ after ${attempts} attempt(s): ${lastError}`,
    });
    return {
      status: "dlq",
      eventId: params.eventId,
      payloadSha256: params.payloadSha256,
      targetUrl: params.targetUrl.toString(),
      attempts,
      httpStatus: lastStatus,
      detail: lastError,
    };
  }
}

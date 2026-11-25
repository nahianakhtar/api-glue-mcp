import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { DlqEntry } from "./types.js";

export class EventLedgerStore {
  private readonly db: DatabaseSync;

  constructor(dbPath: string) {
    if (dbPath !== ":memory:") {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA synchronous = NORMAL;");
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS processed_events (
        event_id TEXT PRIMARY KEY,
        payload_sha256 TEXT NOT NULL,
        target_url TEXT NOT NULL,
        status TEXT NOT NULL,
        http_status INTEGER,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS dlq_events (
        event_id TEXT PRIMARY KEY,
        target_url TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        attempts INTEGER NOT NULL,
        last_status INTEGER,
        last_error TEXT NOT NULL,
        next_retry_at_ms INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
    `);
  }

  hasProcessed(eventId: string): { eventId: string; payloadSha256: string; status: string } | null {
    const stmt = this.db.prepare(
      "SELECT event_id, payload_sha256, status FROM processed_events WHERE event_id = ?",
    );
    const row = stmt.get(eventId) as
      | { event_id: string; payload_sha256: string; status: string }
      | undefined;
    if (!row) return null;
    return { eventId: row.event_id, payloadSha256: row.payload_sha256, status: row.status };
  }

  markProcessed(params: {
    eventId: string;
    payloadSha256: string;
    targetUrl: string;
    status: string;
    httpStatus: number | null;
    nowIso: string;
  }): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO processed_events
         (event_id, payload_sha256, target_url, status, http_status, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        params.eventId,
        params.payloadSha256,
        params.targetUrl,
        params.status,
        params.httpStatus,
        params.nowIso,
      );
    this.db.prepare("DELETE FROM dlq_events WHERE event_id = ?").run(params.eventId);
  }

  enqueueDlq(entry: Omit<DlqEntry, "createdAt" | "updatedAt">, nowIso: string): void {
    const existing = this.db
      .prepare("SELECT created_at FROM dlq_events WHERE event_id = ?")
      .get(entry.eventId) as { created_at: string } | undefined;
    const createdAt = existing?.created_at ?? nowIso;
    this.db
      .prepare(
        `INSERT OR REPLACE INTO dlq_events
         (event_id, target_url, payload_json, payload_sha256, attempts, last_status, last_error, next_retry_at_ms, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        entry.eventId,
        entry.targetUrl,
        entry.payloadJson,
        entry.payloadSha256,
        entry.attempts,
        entry.lastStatus,
        entry.lastError,
        entry.nextRetryAtMs,
        createdAt,
        nowIso,
      );
  }

  listDlq(limit = 50): DlqEntry[] {
    const clamped = Math.max(1, Math.min(500, Math.trunc(limit)));
    const rows = this.db
      .prepare(
        `SELECT event_id, target_url, payload_json, payload_sha256, attempts, last_status, last_error, next_retry_at_ms, created_at, updated_at
         FROM dlq_events
         ORDER BY next_retry_at_ms ASC, event_id ASC
         LIMIT ?`,
      )
      .all(clamped) as Array<{
      event_id: string;
      target_url: string;
      payload_json: string;
      payload_sha256: string;
      attempts: number;
      last_status: number | null;
      last_error: string;
      next_retry_at_ms: number;
      created_at: string;
      updated_at: string;
    }>;

    return rows.map((r) => ({
      eventId: r.event_id,
      targetUrl: r.target_url,
      payloadJson: r.payload_json,
      payloadSha256: r.payload_sha256,
      attempts: r.attempts,
      lastStatus: r.last_status,
      lastError: r.last_error,
      nextRetryAtMs: r.next_retry_at_ms,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
    }));
  }

  close(): void {
    this.db.close();
  }
}

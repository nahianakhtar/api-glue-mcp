import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import { redactSecrets } from "./security.js";
import type { AuditRecord } from "./types.js";

export class JsonlAuditLog {
  readonly path: string;
  private readonly now: () => Date;

  constructor(path: string, now: () => Date = () => new Date()) {
    this.path = path;
    this.now = now;
  }

  append(entry: Omit<AuditRecord, "ts">): AuditRecord {
    const record: AuditRecord = {
      ts: this.now().toISOString(),
      ...entry,
      detail: redactSecrets(entry.detail),
    };
    mkdirSync(dirname(this.path), { recursive: true });
    appendFileSync(this.path, `${JSON.stringify(record)}\n`, { encoding: "utf8" });
    return record;
  }

  tail(limit = 20): AuditRecord[] {
    if (!existsSync(this.path)) {
      return [];
    }
    const clamped = Math.max(1, Math.min(200, Math.trunc(limit)));
    const lines = readFileSync(this.path, "utf8")
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean);
    return lines.slice(-clamped).map((l) => JSON.parse(l) as AuditRecord);
  }
}

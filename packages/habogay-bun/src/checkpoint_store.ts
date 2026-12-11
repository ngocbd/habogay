import { Database } from "bun:sqlite";

export type CheckpointStatus = "pending" | "resumed" | "denied";

export interface StoredSuspendedEffect {
  effect: string;
  op: string;
  channel: string;
  prompt: string;
  requested_cap?: Record<string, unknown>;
}

export interface CheckpointRecord {
  id: string;
  checkpointHash: string;
  programHash: string;
  status: CheckpointStatus;
  suspendedEffect: StoredSuspendedEffect;
  /** Exact BLAKE3-sealed checkpoint JSON produced by `hbg` (persist verbatim in DB/S3). */
  rawJson: string;
  createdAt: string;
  updatedAt: string;
}

/**
 * Pluggable persistence backend for Habogay durable checkpoints.
 * Implement this 3-method interface over Postgres (Drizzle/Prisma/pg), Redis,
 * DynamoDB, or S3 to run stateless multi-replica BunJS servers.
 */
export interface CheckpointStore {
  save(record: CheckpointRecord): Promise<void>;
  load(id: string): Promise<CheckpointRecord | null>;
  markStatus(
    id: string,
    status: CheckpointStatus,
    updatedRawJson?: string,
  ): Promise<void>;
}

/**
 * Zero-dependency in-memory `CheckpointStore` for unit tests, local dev,
 * and single-process BunJS services.
 */
export class InMemoryCheckpointStore implements CheckpointStore {
  private readonly records = new Map<string, CheckpointRecord>();

  async save(record: CheckpointRecord): Promise<void> {
    this.records.set(record.id, { ...record });
  }

  async load(id: string): Promise<CheckpointRecord | null> {
    const rec = this.records.get(id);
    return rec ? { ...rec } : null;
  }

  async markStatus(
    id: string,
    status: CheckpointStatus,
    updatedRawJson?: string,
  ): Promise<void> {
    const existing = this.records.get(id);
    if (!existing) return;
    this.records.set(id, {
      ...existing,
      status,
      rawJson: updatedRawJson ?? existing.rawJson,
      updatedAt: new Date().toISOString(),
    });
  }

  /** Lists all stored checkpoints (useful for approval dashboards & tests). */
  async list(status?: CheckpointStatus): Promise<CheckpointRecord[]> {
    const all = Array.from(this.records.values());
    return status ? all.filter((r) => r.status === status) : all;
  }
}

interface SqliteRow {
  id: string;
  checkpoint_hash: string;
  program_hash: string;
  status: string;
  suspended_effect_json: string;
  raw_json: string;
  created_at: string;
  updated_at: string;
}

/**
 * Production-ready SQL `CheckpointStore` powered by Bun's built-in `bun:sqlite`
 * (supports `:memory:` or a file path on disk; zero external npm dependencies).
 * Serves both as an immediately usable DB store and a direct template for Postgres.
 */
export class SqliteCheckpointStore implements CheckpointStore {
  private readonly db: Database;

  constructor(filename = ":memory:") {
    this.db = new Database(filename, { create: true });
    this.db.run(`
      CREATE TABLE IF NOT EXISTS habogay_checkpoints (
        id TEXT PRIMARY KEY,
        checkpoint_hash TEXT NOT NULL,
        program_hash TEXT NOT NULL,
        status TEXT NOT NULL,
        suspended_effect_json TEXT NOT NULL,
        raw_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
    `);
    this.db.run(
      `CREATE INDEX IF NOT EXISTS idx_hbg_ckpt_status ON habogay_checkpoints(status);`,
    );
  }

  async save(record: CheckpointRecord): Promise<void> {
    this.db
      .query(
        `INSERT OR REPLACE INTO habogay_checkpoints
         (id, checkpoint_hash, program_hash, status, suspended_effect_json, raw_json, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`,
      )
      .run(
        record.id,
        record.checkpointHash,
        record.programHash,
        record.status,
        JSON.stringify(record.suspendedEffect),
        record.rawJson,
        record.createdAt,
        record.updatedAt,
      );
  }

  async load(id: string): Promise<CheckpointRecord | null> {
    const row = this.db
      .query<SqliteRow, [string]>(
        `SELECT * FROM habogay_checkpoints WHERE id = ?1`,
      )
      .get(id);
    if (!row) return null;
    return {
      id: row.id,
      checkpointHash: row.checkpoint_hash,
      programHash: row.program_hash,
      status: row.status as CheckpointStatus,
      suspendedEffect: JSON.parse(
        row.suspended_effect_json,
      ) as StoredSuspendedEffect,
      rawJson: row.raw_json,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  async markStatus(
    id: string,
    status: CheckpointStatus,
    updatedRawJson?: string,
  ): Promise<void> {
    const now = new Date().toISOString();
    if (updatedRawJson !== undefined) {
      this.db
        .query(
          `UPDATE habogay_checkpoints SET status = ?1, raw_json = ?2, updated_at = ?3 WHERE id = ?4`,
        )
        .run(status, updatedRawJson, now, id);
    } else {
      this.db
        .query(
          `UPDATE habogay_checkpoints SET status = ?1, updated_at = ?2 WHERE id = ?3`,
        )
        .run(status, now, id);
    }
  }

  async list(status?: CheckpointStatus): Promise<CheckpointRecord[]> {
    const rows = status
      ? this.db
          .query<SqliteRow, [string]>(
            `SELECT * FROM habogay_checkpoints WHERE status = ?1 ORDER BY created_at DESC`,
          )
          .all(status)
      : this.db
          .query<SqliteRow, []>(
            `SELECT * FROM habogay_checkpoints ORDER BY created_at DESC`,
          )
          .all();

    return rows.map((row) => ({
      id: row.id,
      checkpointHash: row.checkpoint_hash,
      programHash: row.program_hash,
      status: row.status as CheckpointStatus,
      suspendedEffect: JSON.parse(
        row.suspended_effect_json,
      ) as StoredSuspendedEffect,
      rawJson: row.raw_json,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    }));
  }

  close(): void {
    this.db.close();
  }
}

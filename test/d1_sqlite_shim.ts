import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import type { D1Database, D1PreparedStatement } from "../src/types.ts";

class SqliteD1Statement implements D1PreparedStatement {
  private readonly db: DatabaseSync;
  private readonly query: string;
  private readonly params: unknown[];

  constructor(db: DatabaseSync, query: string, params: unknown[] = []) {
    this.db = db;
    this.query = query;
    this.params = params;
  }

  bind(...values: unknown[]): D1PreparedStatement {
    return new SqliteD1Statement(this.db, this.query, values);
  }

  async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
    const stmt = this.db.prepare(this.query);
    const row = stmt.get(...(this.params as never[])) as Record<string, unknown> | undefined;
    if (!row) return null;
    if (colName) {
      return (row[colName] as T) ?? null;
    }
    return row as T;
  }

  async all<T = Record<string, unknown>>(): Promise<{ results: T[]; success: boolean }> {
    const stmt = this.db.prepare(this.query);
    const rows = stmt.all(...(this.params as never[])) as T[];
    return { results: rows, success: true };
  }

  async run(): Promise<{ success: boolean; meta?: { changes?: number } }> {
    const stmt = this.db.prepare(this.query);
    const info = stmt.run(...(this.params as never[]));
    return {
      success: true,
      meta: { changes: Number(info.changes ?? 0) },
    };
  }
}

export function createInMemoryD1(migrationSqlPath: string): D1Database {
  const sqlite = new DatabaseSync(":memory:");
  const sql = readFileSync(migrationSqlPath, "utf8");
  sqlite.exec(sql);
  return {
    prepare(query: string): D1PreparedStatement {
      return new SqliteD1Statement(sqlite, query);
    },
    async exec(query: string): Promise<unknown> {
      sqlite.exec(query);
      return {};
    },
  };
}

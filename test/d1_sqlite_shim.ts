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

  async run<T = Record<string, unknown>>(): Promise<{
    success: boolean;
    results?: T[];
    meta?: { changes?: number };
  }> {
    const stmt = this.db.prepare(this.query);
    if (/\bRETURNING\b/i.test(this.query)) {
      const rows = stmt.all(...(this.params as never[])) as T[];
      return {
        success: true,
        results: rows,
        meta: { changes: rows.length },
      };
    }
    const info = stmt.run(...(this.params as never[]));
    return {
      success: true,
      results: [] as T[],
      meta: { changes: Number(info.changes ?? 0) },
    };
  }
}

export function createInMemoryD1(migrationSqlPaths: string | string[]): D1Database {
  const sqlite = new DatabaseSync(":memory:");
  const paths = Array.isArray(migrationSqlPaths) ? migrationSqlPaths : [migrationSqlPaths];
  for (const p of paths) {
    sqlite.exec(readFileSync(p, "utf8"));
  }
  return {
    prepare(query: string): D1PreparedStatement {
      return new SqliteD1Statement(sqlite, query);
    },
    async batch<T = Record<string, unknown>>(statements: D1PreparedStatement[]) {
      sqlite.exec("BEGIN");
      try {
        const out = [];
        for (const s of statements) {
          out.push(await s.run<T>());
        }
        sqlite.exec("COMMIT");
        return out;
      } catch (err) {
        sqlite.exec("ROLLBACK");
        throw err;
      }
    },
    async exec(query: string): Promise<unknown> {
      sqlite.exec(query);
      return {};
    },
  };
}

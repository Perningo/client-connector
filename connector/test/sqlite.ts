import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import type { D1Like } from "../src/types";

export function openDb(): DatabaseSync {
  const db = new DatabaseSync(":memory:");
  const dir = fileURLToPath(new URL("../migrations/", import.meta.url));
  for (const name of readdirSync(dir).filter((file) => file.endsWith(".sql")).sort()) {
    db.exec(readFileSync(join(dir, name), "utf8"));
  }
  return db;
}

export function asD1(db: DatabaseSync): D1Like {
  return {
    prepare(sql: string) {
      return {
        bind(...params: unknown[]) {
          return {
            async all() {
              return { results: db.prepare(sql).all(...(params as never[])) as unknown[] };
            },
            async run() {
              db.prepare(sql).run(...(params as never[]));
              return { success: true };
            },
            async first() {
              return db.prepare(sql).get(...(params as never[])) ?? null;
            },
          };
        },
      };
    },
  };
}

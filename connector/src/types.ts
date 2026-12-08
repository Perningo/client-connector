export type Access = "updates" | "mailbox" | "both";

export interface ClientRecord {
  id: string;
  access: Access;
  paused: boolean;
  botLabels: string[];
  routineIds: string[];
  connectorIds: string[];
}

export interface D1Bound {
  all(): Promise<{ results?: unknown[] }>;
  run(): Promise<unknown>;
  first(): Promise<unknown>;
}

export interface D1Like {
  prepare(sql: string): { bind(...params: unknown[]): D1Bound };
}

export interface Sql {
  source: object;
  all<T>(sql: string, params?: unknown[]): Promise<T[]>;
  first<T>(sql: string, params?: unknown[]): Promise<T | null>;
  run(sql: string, params?: unknown[]): Promise<void>;
}

export function allowsUpdates(access: Access): boolean {
  return access === "updates" || access === "both";
}

export function allowsMailbox(access: Access): boolean {
  return access === "mailbox" || access === "both";
}

export function sqlFromD1(db: D1Like): Sql {
  return {
    source: db,
    async all<T>(sql: string, params: unknown[] = []): Promise<T[]> {
      const result = await db.prepare(sql).bind(...params).all();
      return (result.results ?? []) as T[];
    },
    async first<T>(sql: string, params: unknown[] = []): Promise<T | null> {
      return (await db.prepare(sql).bind(...params).first()) as T | null;
    },
    async run(sql: string, params: unknown[] = []): Promise<void> {
      await db.prepare(sql).bind(...params).run();
    },
  };
}

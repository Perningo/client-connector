export interface ParsedArgs {
  command: string;
  flags: Map<string, string[]>;
  local: boolean;
  remote: boolean;
  persistTo?: string;
}

const BOOLEANS = new Set(["local", "help"]);

export function parseArgs(argv: string[]): ParsedArgs {
  const command = argv[0] ?? "help";
  const flags = new Map<string, string[]>();
  let local = true;
  let remote = false;
  let persistTo: string | undefined;
  for (let i = 1; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === undefined) continue;
    if (arg === "--local") {
      local = true;
      remote = false;
      continue;
    }
    if (arg === "--remote") {
      remote = true;
      local = false;
      continue;
    }
    if (arg === "--help" || arg === "-h") {
      flags.set("help", ["true"]);
      continue;
    }
    if (!arg.startsWith("--")) throw new Error(`Unexpected argument ${arg}`);
    const name = arg.slice(2);
    if (BOOLEANS.has(name)) {
      flags.set(name, ["true"]);
      continue;
    }
    const value = argv[i + 1];
    if (value === undefined || value.startsWith("--")) throw new Error(`Missing value for --${name}`);
    i++;
    if (name === "persist-to") {
      persistTo = value;
      continue;
    }
    const existing = flags.get(name) ?? [];
    existing.push(value);
    flags.set(name, existing);
  }
  return { command, flags, local, remote, persistTo };
}

export function one(flags: Map<string, string[]>, name: string): string | undefined {
  const values = flags.get(name);
  if (values === undefined || values.length === 0) return undefined;
  if (values.length > 1) throw new Error(`Use --${name} once.`);
  return values[0];
}

export function many(flags: Map<string, string[]>, name: string): string[] {
  return flags.get(name) ?? [];
}

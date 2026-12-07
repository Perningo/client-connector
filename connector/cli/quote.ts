export function sqlQuote(value: string): string {
  if (value.includes("\u0000")) throw new Error("invalid text");
  return `'${value.replaceAll("'", "''")}'`;
}

export function sqlJson(values: readonly string[]): string {
  return sqlQuote(JSON.stringify(values));
}

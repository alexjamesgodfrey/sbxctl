// Imports nothing: `sbx COMMAND --help` loads it, with what a command's --json has (control/api/command-docs.ts).

/** A JSON value as TOML, the way `sbx profile set` takes it: a table (also one in a list) inline, in one argument. */
export const tomlLiteral = (value: unknown): string => {
  if (Array.isArray(value)) return `[${value.map(tomlLiteral).join(", ")}]`
  if (value !== null && typeof value === "object") return `{ ${Object.entries(value).map(([key, one]) => `${JSON.stringify(key)} = ${tomlLiteral(one)}`).join(", ")} }`
  return JSON.stringify(value)
}

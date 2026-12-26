/**
 * What a command's `--json` document looks like, in a line for `sbx COMMAND --help`: its fields'
 * names, from the same schema its operation has (command-docs.ts). Whoever reads the document with
 * a script needs the names, and guesses them when nothing says them.
 */
import { rowsFor } from "../../commands.ts"
import { COMMAND_DOCS } from "./command-docs.ts"
import type { JsonSchema } from "./operation.ts"

const fields = (schema: JsonSchema | undefined): string => {
  const one = schema as { properties?: Record<string, JsonSchema>; items?: JsonSchema; anyOf?: JsonSchema[]; enum?: unknown[] } | undefined
  if (!one) return ""
  if (one.properties) {
    return `{ ${Object.entries(one.properties).map(([key, value]) => {
      const inner = fields(value)
      return inner ? `${key}: ${inner}` : key
    }).join(", ")} }`
  }
  if (one.items) {
    const inner = fields(one.items)
    return inner ? `[${inner}]` : "[]"
  }
  if (one.enum) return one.enum.map((value) => JSON.stringify(value)).join("|")
  if (one.anyOf) return one.anyOf.map(fields).find(Boolean) ?? ""
  return ""
}

/** "  --json prints { sandboxes: [{ name, ... }] }", or nothing for a command that prints none. */
export const shapeText = (words: ReadonlyArray<string>): string => {
  const rows = rowsFor(words)
  const row = rows.length === 1 ? rows[0]! : undefined
  const shape = row && row.json !== "no" ? fields(COMMAND_DOCS[row.name]?.output) : ""
  return shape ? `  ${row!.json === "always" ? "prints" : "--json prints"} (on stdout alone; progress and warnings are on stderr): ${shape}\n` : ""
}

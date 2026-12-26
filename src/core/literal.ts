/** A setting's value as it is given on a command line, and as TOML writes it. */
import { parse } from "smol-toml"
import { SbxError } from "./provider.ts"

/** A JSON value as TOML, the way `sbx profile set` takes it: a table (also one in a list) inline, in one argument. */
export const tomlLiteral = (value: unknown): string => {
  if (Array.isArray(value)) return `[${value.map(tomlLiteral).join(", ")}]`
  if (value !== null && typeof value === "object") return `{ ${Object.entries(value).map(([key, one]) => `${JSON.stringify(key)} = ${tomlLiteral(one)}`).join(", ")} }`
  return JSON.stringify(value)
}

const isToml = (literal: string) => {
  try {
    parse(`v = ${literal}`)
    return true
  } catch {
    return false
  }
}

/**
 * What was given, as TOML: a TOML value as it is (false, 16384, "x", ["a"]), a list or a table
 * written as JSON as the same in TOML, and anything else as text. What starts as a list or a table
 * and is neither is refused: kept as text it would be a setting of the wrong kind, and a profile
 * that no longer resolves.
 */
export const givenLiteral = (given: string): string => {
  if (isToml(given)) return given
  if (/^\s*[[{]/.test(given)) {
    try {
      const literal = tomlLiteral(JSON.parse(given))
      if (isToml(literal)) return literal
    } catch {
      // Not JSON either: said below.
    }
    throw new SbxError({ message: `the value starts as a ${given.trim()[0] === "[" ? "list" : "table"} and is neither TOML nor JSON: ${given}. As TOML: '["a", "b"]', '{ key = "value" }', '[{ name = "web", port = 3000 }]'` })
  }
  return JSON.stringify(given)
}

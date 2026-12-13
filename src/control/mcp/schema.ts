/**
 * Checking a value against an operation's JSON Schema, before it runs: the part of JSON Schema
 * (2020-12) that operations use. The first problem is said in words a model can act on
 * ("input.name: required"), or nothing when there is none.
 */
import type { JsonSchema } from "../api/operation.ts"

const typeName = (value: unknown) => (value === null ? "null" : Array.isArray(value) ? "array" : Number.isInteger(value) ? "integer" : typeof value)

const fits = (type: string, value: unknown) => {
  const is = typeName(value)
  return type === is || (type === "number" && is === "integer")
}

const patterns = new Map<string, RegExp | null>()
const patternOf = (source: string) => {
  if (!patterns.has(source)) {
    try {
      patterns.set(source, new RegExp(source, "u"))
    } catch {
      patterns.set(source, null)
    }
  }
  return patterns.get(source)!
}

/** The first way `value` is not what `schema` says, at `at`; undefined when it is. */
export const validate = (schema: JsonSchema | undefined, value: unknown, at = "value", depth = 0): string | undefined => {
  if (!schema || typeof schema !== "object" || depth > 32) return undefined
  const s = schema as Record<string, unknown>
  const union = (s.anyOf ?? s.oneOf) as JsonSchema[] | undefined
  if (Array.isArray(union)) {
    const problems = union.map((one) => validate(one, value, at, depth + 1))
    if (problems.every((problem) => problem !== undefined)) return problems[0]
  }
  if (Array.isArray(s.allOf)) for (const one of s.allOf as JsonSchema[]) {
    const problem = validate(one, value, at, depth + 1)
    if (problem) return problem
  }
  if (s.type !== undefined) {
    const types = (Array.isArray(s.type) ? s.type : [s.type]) as string[]
    if (!types.some((type) => fits(type, value))) return `${at}: is ${typeName(value)}, not ${types.join(" or ")}`
  }
  if (Array.isArray(s.enum) && !s.enum.some((one) => JSON.stringify(one) === JSON.stringify(value))) return `${at}: is ${JSON.stringify(value)}, not one of ${s.enum.map((one) => JSON.stringify(one)).join(", ")}`
  if (s.const !== undefined && JSON.stringify(s.const) !== JSON.stringify(value)) return `${at}: is not ${JSON.stringify(s.const)}`
  if (typeof value === "string") {
    if (typeof s.minLength === "number" && value.length < s.minLength) return `${at}: is shorter than ${s.minLength}`
    if (typeof s.maxLength === "number" && value.length > s.maxLength) return `${at}: is longer than ${s.maxLength}`
    if (typeof s.pattern === "string" && patternOf(s.pattern) && !patternOf(s.pattern)!.test(value)) return `${at}: ${JSON.stringify(value)} does not match ${s.pattern}`
  }
  if (typeof value === "number") {
    if (typeof s.minimum === "number" && value < s.minimum) return `${at}: is less than ${s.minimum}`
    if (typeof s.maximum === "number" && value > s.maximum) return `${at}: is more than ${s.maximum}`
  }
  if (Array.isArray(value)) {
    if (typeof s.minItems === "number" && value.length < s.minItems) return `${at}: has fewer than ${s.minItems} items`
    if (typeof s.maxItems === "number" && value.length > s.maxItems) return `${at}: has more than ${s.maxItems} items`
    if (s.items && typeof s.items === "object")
      for (const [i, one] of value.entries()) {
        const problem = validate(s.items as JsonSchema, one, `${at}[${i}]`, depth + 1)
        if (problem) return problem
      }
  }
  if (value && typeof value === "object" && !Array.isArray(value)) {
    const object = value as Record<string, unknown>
    for (const key of (s.required ?? []) as string[]) if (object[key] === undefined) return `${at}.${key}: is required`
    const properties = (s.properties ?? {}) as Record<string, JsonSchema>
    for (const [key, one] of Object.entries(object)) {
      if (one === undefined) continue
      if (key in properties) {
        const problem = validate(properties[key], one, `${at}.${key}`, depth + 1)
        if (problem) return problem
      } else if (s.additionalProperties === false) {
        const known = Object.keys(properties)
        return `${at}.${key}: is not one it takes${known.length ? ` (it takes ${known.join(", ")})` : ""}`
      } else if (s.additionalProperties && typeof s.additionalProperties === "object") {
        const problem = validate(s.additionalProperties as JsonSchema, one, `${at}.${key}`, depth + 1)
        if (problem) return problem
      }
    }
    if (typeof s.minProperties === "number" && Object.keys(object).length < s.minProperties) return `${at}: has fewer than ${s.minProperties} entries`
  }
  return undefined
}

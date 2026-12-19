// The only deployment data sent to signed-in browsers. No AWS outputs, environment
// entries, config contents, repository URLs, account IDs or secret names.
import * as S from "effect/Schema"
import { gunzipSync } from "node:zlib"

const service = S.Literals(["network", "access", "release", "role", "secrets", "host", "disk", "balancer", "certificate", "edge", "dns"])
const stack = S.Struct({
  version: S.Literal(1),
  name: S.String,
  region: S.String,
  newVpc: S.Boolean,
  inputs: S.Array(S.Struct({ key: S.String, label: S.String, value: S.String })),
  instance: S.String,
  architecture: S.String,
  diskGiB: S.Number,
  port: S.Int,
  domain: S.String,
  bun: S.String,
  ref: S.String,
  customRepo: S.Boolean,
  config: S.String,
  variables: S.Int,
  policies: S.Int,
  secrets: S.Int,
  groups: S.Int,
  agentPort: S.Int,
  ports: S.Array(S.Int),
  nodes: S.Array(
    S.Struct({
      kind: service,
      parent: S.Union([service, S.Literal("clients")]),
      resources: S.Array(S.String),
    }),
  ),
})
export type ControlStack = typeof stack.Type

// Old installations and hosts running sbx serve directly have no stack description.
export function controlStack(value = process.env.SBX_CONTROL_STACK): ControlStack | undefined {
  if (!value) return
  try {
    const data = S.decodeUnknownSync(stack)(JSON.parse(gunzipSync(Buffer.from(value, "base64url"), { maxOutputLength: 65536 }).toString()))
    const parents = new Map(data.nodes.map(({ kind, parent }) => [kind, parent]))
    if (parents.size !== data.nodes.length || !parents.has("host")) return
    // Every node must lead back to the client, without a cycle.
    for (const node of data.nodes) {
      const seen = new Set<string>()
      let parent = node.parent
      while (parent !== "clients") {
        if (seen.has(parent)) return
        seen.add(parent)
        const next = parents.get(parent)
        if (!next) return
        parent = next
      }
    }
    return data
  } catch {
    return undefined
  }
}

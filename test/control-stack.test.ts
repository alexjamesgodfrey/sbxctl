import { test, expect } from "bun:test"
import { gzipSync } from "node:zlib"
import { controlStack, type ControlStack } from "../src/control/stack.ts"

function deploy(options: Record<string, string> = {}) {
  const env = Object.fromEntries(Object.entries(options).map(([k, v]) => ["SBX_CONTROL_" + k, v]))
  const result = Bun.spawnSync([process.execPath, import.meta.dir + "/control-stack-fixture.ts", JSON.stringify(env)])
  if (result.exitCode) throw Error(result.stderr.toString())
  const data = JSON.parse(result.stdout.toString()) as { resources: string[]; ports: number[]; stack: ControlStack; bytes: number }
  if (data.stack) {
    expect(data.stack.nodes.flatMap((n) => n.resources).sort()).toEqual(data.resources.sort())
    expect(data.stack.ports).toEqual([...new Set(data.ports)])
  }
  return data
}

test("the default control plane describes exactly the resources requested by Effect", () => {
  const { stack } = deploy()
  expect(stack).toMatchObject({
    name: "sbx-control",
    newVpc: true,
    instance: "t4g.medium",
    architecture: "arm64",
    diskGiB: 80,
    agentPort: 8082,
  })
  expect(stack.nodes.map((n) => n.kind).sort()).toEqual(["balancer", "disk", "edge", "host", "network", "release", "role"])
  expect(stack.nodes.find((n) => n.kind === "network")?.resources).toContain("Network")
  expect(stack.inputs.map((i) => i.key)).toHaveLength(15)
  expect(stack.inputs.find((i) => i.key === "SBX_CONTROL_CONFIG")?.value).toBe("sbxctl.config.ts")
})

test("all control inputs reach the dashboard without private configuration or identifiers", () => {
  const settings = {
    NAME: "build-fleet",
    DOMAIN: "Build.Example.com.",
    SUBNET: "subnet-hidden",
    VPC: "vpc-hidden",
    INSTANCE: "m7i.xlarge",
    DISK_GIB: "256",
    BUN: "1.4.5",
    SBXCTL: "v0.5.95",
    SBXCTL_REPO: "https://hidden.example.com/org/repo",
    CONFIG: import.meta.dir + "/../package.json",
    ENV: "FOO=hidden,MODE=test",
    POLICIES: "arn:hidden,arn:other",
    READ_SECRETS: "hidden-key,second",
    LET_IN: "sg-hidden,sg-test",
    AGENT_PORT: "9082",
  }
  const { stack } = deploy(settings)
  expect(stack.inputs.map((i) => i.key).sort()).toEqual(
    Object.keys(settings)
      .map((k) => "SBX_CONTROL_" + k)
      .sort(),
  )
  expect(stack).toMatchObject({
    newVpc: false,
    domain: "build.example.com",
    diskGiB: 256,
    instance: "m7i.xlarge",
    architecture: "x86_64",
    customRepo: true,
    config: "config.toml",
    policies: 2,
    variables: 2,
    secrets: 2,
    groups: 2,
    ports: [443, 9082, 8445, 8081],
  })
  const nodes = Object.fromEntries(stack.nodes.map((n) => [n.kind, n]))
  expect(nodes.dns?.resources).toEqual(["NameA", "NameAAAA"])
  expect(nodes.certificate?.parent).toBe("edge")
  expect(nodes.network?.resources).toEqual(["Front", "Access"])
  expect(nodes.secrets?.parent).toBe("role")
  expect(nodes.access?.resources).toHaveLength(8)
  expect(JSON.stringify(stack)).not.toMatch(/hidden|123456789012|package.json|FOO|sg-test|arn:other|second/)
})

test("the gateway can be disabled or share the HTTPS rule", () => {
  for (const port of ["0", "443"]) {
    const { stack } = deploy({ LET_IN: "sg-private", AGENT_PORT: port })
    expect(stack.ports).toEqual([443, 8445, 8081])
    expect(stack.inputs.find((i) => i.key.endsWith("_AGENT_PORT"))?.value).toBe(port === "0" ? "Disabled" : "TCP 443")
  }
})

test("the release keeps room for the configuration if the diagram would exceed the SSM limit", () => {
  const { stack, bytes } = deploy({ ENV: "LARGE=" + "x".repeat(7000), CONFIG: import.meta.dir + "/../tsconfig.json" })
  expect(bytes).toBeLessThanOrEqual(8192)
  expect(stack).toBeUndefined()
})

test("malformed, unknown or cyclic stack data falls back to runtime connections", () => {
  const encode = (value: unknown) => gzipSync(JSON.stringify(value)).toString("base64url")
  expect(controlStack("")).toBeUndefined()
  expect(controlStack("broken")).toBeUndefined()
  const { stack } = deploy()
  expect(controlStack(encode({ ...stack, version: 2 }))).toBeUndefined()
  expect(controlStack(encode({ ...stack, nodes: [{ kind: "host", parent: "host", resources: [] }] }))).toBeUndefined()
  expect(controlStack(encode({ ...stack, private: "hidden" }))).toEqual(stack)
})

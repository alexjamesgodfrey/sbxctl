// Run in a separate Bun process. Keep the real Effect program and Config
// provider, replacing only Alchemy and AWS so no account or credentials are used.
import { mock } from "bun:test"
import * as Effect from "effect/Effect"
import * as ConfigProvider from "effect/ConfigProvider"
import { workspacePage } from "../src/control/workspace.ts"

const resources: string[] = []
const ports: number[] = []
let release = ""
const resource = (id: string, props: { value?: string; fromPort?: number }) => {
  resources.push(id)
  if (props.fromPort) ports.push(props.fromPort)
  if (id === "Release") release = props.value!
  return Effect.succeed({ privateSubnetIds: ["subnet-test"] })
}
const service = new Proxy({}, { get: (_, key) => (key === "managedPrefixListId" ? () => "prefix" : resource) })
mock.module("@alchemy.run/aws", () => ({
  providers: () => [],
  state: () => ({}),
  AWSEnvironment: { current: Effect.succeed({ accountId: "123456789012", region: "us-west-2" }) },
  EC2: service,
  SSM: service,
  IAM: service,
  ELBv2: service,
  ACM: service,
  CloudFront: service,
  Route53: service,
}))
mock.module("alchemy", () => ({ Stack: (_: string, __: unknown, program: unknown) => program }))
mock.module("alchemy/Output", () => ({ interpolate: () => "" }))

const entry = "../infra/control/alchemy.run.ts"
const program = (await import(entry)).default
const env = { SBX_CONTROL_CONFIG: import.meta.path, ...JSON.parse(process.argv[2]!) }
Effect.runSync(Effect.provideService(program, ConfigProvider.ConfigProvider, ConfigProvider.fromEnvRecord(env)))
const { environment } = JSON.parse(release)
const encoded = environment.find((line: string) => line.startsWith("SBX_CONTROL_STACK="))?.split("=")[1]
delete process.env.SBX_CONTROL_STACK
if (encoded) process.env.SBX_CONTROL_STACK = encoded
const html = await workspacePage({}).text()
const { stack } = JSON.parse(html.match(/id="dashboard-context" type="application.json">(.+?)<\/script>/)![1]!)
console.log(JSON.stringify({ resources, ports, stack, bytes: Buffer.byteLength(release) }))

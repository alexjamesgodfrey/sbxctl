/**
 * Unit tests for pure-TS X.509 CA generation (`src/providers/nitro/x509.ts`),
 * Nitro EKS infra builders & validators (`infra/nitro/spec.ts`), and static
 * regression checks on `infra/nitro/alchemy.run.ts`.
 */
import { describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { X509Certificate } from "node:crypto"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import {
  NODE_DAEMON_BIN,
  SNAPSHOT_PROXY_IMAGE,
  buildDaemonCommand,
  buildNodePoolRequirements,
  buildNodePools,
  buildSystemControlRoleRules,
  parseNodeInstanceTypes,
  resolveDaemonImage,
  resolveStorageConfig,
  validateControlCidr,
} from "../infra/nitro/spec.ts"
import { generateSelfSignedCa, x509SubjectHash } from "../src/providers/nitro/x509.ts"

const REPO_ROOT = resolve(import.meta.dir, "..")
const hasOpenssl = spawnSync("openssl", ["version"]).status === 0

describe("x509.ts pure-TS CA and OpenSSL subject hash", () => {
  test("generateSelfSignedCa creates a valid v3 CA with matching OpenSSL asn1_string_canon subject hash", () => {
    const names = ["sbx-nitro egress proxy", "simple", "  Mixed   Case\tName  ", "UPPER\r\n   multiple   spaces\v", "api-pod.sbx.local", "unicode-Café-CN"]
    const dir = mkdtempSync(join(tmpdir(), "sbx-x509-test-"))
    try {
      for (const [idx, cn] of names.entries()) {
        const hash = x509SubjectHash(cn)
        expect(hash).toMatch(/^[0-9a-f]{8}$/)
        expect(x509SubjectHash(cn)).toBe(hash)
        if (idx === 0 || hasOpenssl) {
          const ca = generateSelfSignedCa(cn, idx === 0 ? { validityDays: 14 } : undefined)
          expect(ca.caHash).toBe(hash)
          if (idx === 0) {
            expect(ca.caKey).toContain("BEGIN PRIVATE KEY")
            expect(ca.caCert).toContain("BEGIN CERTIFICATE")
            const parsed = new X509Certificate(ca.caCert)
            expect(parsed.ca).toBe(true)
            expect(parsed.subject).toContain(`CN=${cn}`)
            expect(parsed.issuer).toBe(parsed.subject)
            expect(parsed.verify(parsed.publicKey)).toBe(true)
          }
          if (hasOpenssl) {
            const crtPath = join(dir, "ca.crt")
            writeFileSync(crtPath, ca.caCert)
            const res = spawnSync("openssl", ["x509", "-in", crtPath, "-noout", "-subject_hash"], { encoding: "utf8" })
            expect(res.status).toBe(0)
            expect(res.stdout.trim()).toBe(hash)
          }
        }
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe("infra/nitro/spec.ts validators and builders", () => {
  test("validateControlCidr accepts /24../32 canonical IPv4 CIDRs and rejects broad or invalid ones", () => {
    for (const valid of ["10.0.1.0/24", "172.16.4.128/25", "192.168.10.5/32", "10.20.30.0/28"]) {
      expect(() => validateControlCidr(valid)).not.toThrow()
    }
    for (const bad of ["0.0.0.0/0", "10.0.0.0/16", "10.0.0.0/23", "10.0.1.5/24", "224.0.0.0/24", "0.1.2.0/24", "999.0.0.0/24", "not-a-cidr"]) {
      expect(() => validateControlCidr(bad)).toThrow()
    }
  })

  test("parseNodeInstanceTypes parses comma-separated EC2 instance types, deduplicates, and rejects invalid formats", () => {
    expect(parseNodeInstanceTypes("", "SBX_NODE_INSTANCE_TYPE")).toEqual([])
    expect(parseNodeInstanceTypes("  ", "SBX_NODE_INSTANCE_TYPE")).toEqual([])
    expect(parseNodeInstanceTypes("m8gd.16xlarge", "SBX_NODE_INSTANCE_TYPE")).toEqual(["m8gd.16xlarge"])
    expect(parseNodeInstanceTypes("m8gd.16xlarge, c7gd.8xlarge, m8gd.16xlarge", "SBX_NODE_INSTANCE_TYPE")).toEqual([
      "m8gd.16xlarge",
      "c7gd.8xlarge",
    ])
    expect(() => parseNodeInstanceTypes(",,,", "SBX_NODE_INSTANCE_TYPE")).toThrow()
    expect(() => parseNodeInstanceTypes("invalid_type", "SBX_NODE_INSTANCE_TYPE")).toThrow("invalid EC2 instance type")
  })

  const baseStorage = { nodeStorage: "auto", nodeDiskGb: 300, rawCacheMaxGb: "", nodeInstanceTypes: [] as string[], warmNodeInstanceTypes: [] as string[] }

  test("resolveStorageConfig resolves auto, instance-store, gp3, cache caps, and warm instance overrides", () => {
    for (const [over, expected] of [
      [{}, { nodeStorage: "auto", cacheMaxGb: 80, useGp3Fallback: true, preferNvme: true, effectiveWarmInstanceTypes: [] }],
      [{ nodeInstanceTypes: ["m8g.8xlarge"], warmNodeInstanceTypes: ["c7gd.4xlarge"] }, { nodeStorage: "auto", cacheMaxGb: 80, useGp3Fallback: false, preferNvme: false, effectiveWarmInstanceTypes: ["c7gd.4xlarge"] }],
      [{ nodeStorage: "instance-store", nodeDiskGb: 100, rawCacheMaxGb: "500", nodeInstanceTypes: ["m8gd.16xlarge"] }, { nodeStorage: "instance-store", cacheMaxGb: 500, useGp3Fallback: false, preferNvme: true, effectiveWarmInstanceTypes: ["m8gd.16xlarge"] }],
      [{ nodeStorage: "gp3", nodeDiskGb: 200, rawCacheMaxGb: "100" }, { nodeStorage: "gp3", cacheMaxGb: 100, useGp3Fallback: false, preferNvme: false, effectiveWarmInstanceTypes: [] }],
    ] as Array<[Partial<typeof baseStorage>, Record<string, unknown>]>) {
      expect(resolveStorageConfig({ ...baseStorage, ...over })).toEqual(expected as any)
    }
    expect(() => resolveStorageConfig({ ...baseStorage, nodeStorage: "ebs", nodeDiskGb: 200 })).toThrow("SBX_NODE_STORAGE")
    expect(() => resolveStorageConfig({ ...baseStorage, nodeStorage: "gp3", nodeDiskGb: 200, rawCacheMaxGb: "101" })).toThrow("SBX_CACHE_MAX_GB")
  })

  test("buildNodePoolRequirements & buildNodePools build fallback NVMe/gp3 pools and pinned instance-type pools", () => {
    const poolBase = { prefix: "sbx", nodeClassName: "sbx", zone: "us-west-2a", warmCpu: "16" }
    const autoPools = buildNodePools({ ...poolBase, labels: { "sbxctl.dev/app": "sbx" }, warmNodes: 1, storage: resolveStorageConfig(baseStorage), nodeInstanceTypes: [] })
    expect(autoPools.map((p) => [p.name, p.spec.weight])).toEqual([["sbx", 50], ["sbx-gp3", 10], ["sbx-warm", undefined]])
    const sbxReqs = autoPools[0]!.spec.template.spec.requirements
    expect(sbxReqs.some((r) => r.key === "eks.amazonaws.com/instance-local-nvme" && r.operator === "Gt")).toBe(true)
    expect(sbxReqs.some((r) => r.key === "kubernetes.io/arch" && r.values[0] === "arm64")).toBe(true)
    expect(autoPools[1]!.spec.template.spec.requirements.some((r) => r.key === "eks.amazonaws.com/instance-local-nvme")).toBe(false)

    const pinnedPools = buildNodePools({
      ...poolBase, labels: {}, warmNodes: 2, nodeInstanceTypes: ["m8gd.16xlarge"],
      storage: resolveStorageConfig({ ...baseStorage, nodeStorage: "instance-store", nodeInstanceTypes: ["m8gd.16xlarge"], warmNodeInstanceTypes: ["c8gd.4xlarge"] }),
    })
    expect(pinnedPools.map((p) => p.name)).toEqual(["sbx", "sbx-warm"])
    const mainReqs = buildNodePoolRequirements({ zone: "us-west-2a", nvme: true, instanceTypes: ["m8gd.16xlarge"] })
    expect(mainReqs.some((r) => r.key === "node.kubernetes.io/instance-type" && r.values[0] === "m8gd.16xlarge")).toBe(true)
    expect(mainReqs.some((r) => r.key === "eks.amazonaws.com/instance-category")).toBe(false)
    expect(mainReqs.some((r) => r.key === "eks.amazonaws.com/instance-generation")).toBe(false)
    const warmReqs = pinnedPools[1]!.spec.template.spec.requirements
    expect(warmReqs.some((r) => r.key === "node.kubernetes.io/instance-type" && r.values[0] === "c8gd.4xlarge")).toBe(true)
    expect(warmReqs.some((r) => r.key === "eks.amazonaws.com/instance-local-nvme")).toBe(true)
    expect(warmReqs.some((r) => r.key === "eks.amazonaws.com/instance-cpu")).toBe(false)
  })

  test("buildSystemControlRoleRules grants minimal portforward and resourceNames-scoped secrets without pods/exec or egress-ca", () => {
    const withCache = buildSystemControlRoleRules("sbx", 100)
    expect(withCache.some((r) => r.resources.includes("pods/portforward") && r.verbs.includes("create"))).toBe(true)
    expect(withCache.some((r) => r.resources.includes("pods/exec"))).toBe(false)
    const secretRule = withCache.find((r) => r.resources.includes("secrets"))!
    expect(secretRule.resourceNames).toEqual(["sbx-node-proxy-auth", "sbx-snapshot-proxy-auth", "sbx-agent-master", "sbx-blob-cache-auth"])
    expect(secretRule.resourceNames!.some((n) => n.includes("egress-ca"))).toBe(false)

    const noCache = buildSystemControlRoleRules("team", 0)
    expect(noCache.find((r) => r.resources.includes("secrets"))!.resourceNames).toEqual([
      "team-node-proxy-auth",
      "team-snapshot-proxy-auth",
      "team-agent-master",
    ])
  })
  test("resolveDaemonImage and buildDaemonCommand configure Rust node-daemon and trixie snapshot-proxy without Python blob/node fallbacks", () => {
    expect(resolveDaemonImage("", "123.dkr.ecr.us-west-2.amazonaws.com/sbx-images")).toBe(
      "123.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-node-daemon",
    )
    expect(resolveDaemonImage("  123.dkr.ecr.us-west-2.amazonaws.com/custom:v2  ", "ignored")).toBe(
      "123.dkr.ecr.us-west-2.amazonaws.com/custom:v2",
    )
    expect(() => resolveDaemonImage("", "  ")).toThrow()
    expect(SNAPSHOT_PROXY_IMAGE).toBe("public.ecr.aws/docker/library/python:3.12-slim-trixie")
    expect(buildDaemonCommand("blob-cache")).toEqual([NODE_DAEMON_BIN, "blob-cache", "/etc/sbx-cache-cfg/config.json"])
    expect(buildDaemonCommand("node-proxy")).toEqual([NODE_DAEMON_BIN, "node-proxy", "/etc/sbx-node-proxy-cfg/config.json"])
    expect(buildDaemonCommand("snapshot-proxy")).toEqual([
      "python3",
      "/etc/sbx-snapshot-cfg/snapshot-daemon.py",
      "/etc/sbx-snapshot-cfg/config.json",
    ])
  })
})

describe("infra/nitro/alchemy.run.ts & infra/control/alchemy.run.ts wiring regressions", () => {
  test("preserves main baseline, x509.ts import, shared DaemonSets, NetworkPolicies, and Agent Gateway SG rules", () => {
    const src = readFileSync(join(REPO_ROOT, "infra", "nitro", "alchemy.run.ts"), "utf8")
    const controlSrc = readFileSync(join(REPO_ROOT, "infra", "control", "alchemy.run.ts"), "utf8")
    expect(src).not.toContain('"pods/proxy"')
    expect(src).not.toContain("blob-cache.py")
    expect(src).not.toContain("node-proxy.py")
    expect(src).not.toContain('"k8s-app": "kube-dns"')
    for (const token of [
      'from "./spec.ts"', 'from "../../src/providers/nitro/x509.ts"', "python:3.12-slim-trixie", "secretsmanager:DeleteSecret",
      'buildDaemonCommand("blob-cache")', 'buildDaemonCommand("node-proxy")', 'buildDaemonCommand("snapshot-proxy")',
      'resources: ["nodes"], verbs: ["get", "list", "watch"]', 'const systemNamespaceName = `${app}-system`',
      '"SystemNamespace"', '"SystemControlRole"', '"SystemControlRoleBinding"', '"SnapshotProxy"', '"NodeProxy"', '"BlobCache"',
      "buildSystemControlRoleRules", "CONTROL_PRINCIPALS", "systemNamespace: systemNamespaceName",
      "node-proxy-auth", "snapshot-proxy-auth", "agent-master", "egress-ca", "egress-ca-pub", "agent-gateway",
      "sandbox-isolation", '"sbx_daemon_lib.py"', "runAsNonRoot: true", 'updateStrategy: { type: "OnDelete" }',
      'internalTrafficPolicy: "Local"', 'values: ["sandbox", "standby"]', 'values: ["sandbox", "standby", "snapshot"]',
      'policyTypes: ["Ingress", "Egress"]', 'const VPC_CIDR = "10.77.0.0/16"', '"172.20.0.10/32"', '"169.254.169.253/32"',
      '{ protocol: "UDP", port: 53 }, { protocol: "TCP", port: 53 }',
      "vpcId: network.vpcId", "privateSubnetIds: network.privateSubnetIds",
      "clusterSecurityGroupId: cluster.resourcesVpcConfig.clusterSecurityGroupId",
    ]) {
      expect(src).toContain(token)
    }
    for (const token of ["SBX_CONTROL_AGENT_PORT", "LetInAgentGw", "LetInNodeProxyAdmin", "LetInSnapshotAdmin", "referencedGroupId: group.groupId"]) {
      expect(controlSrc).toContain(token)
    }
  })
})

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
  buildBlobCachePolicySpec,
  buildDaemonCommand,
  buildNamespaceSandboxFrom,
  buildNodePoolRequirements,
  buildNodePools,
  buildNodeProxyPolicySpec,
  buildSandboxIsolationSpec,
  buildSandboxPublicEgressSpec,
  buildSnapshotProxyPolicySpec,
  buildSystemControlRoleRules,
  parseFencedApps,
  parseNodeInstanceTypes,
  resolveDaemonImage,
  resolveStorageConfig,
  validateControlCidr,
  type K8sLabelSelector,
  type K8sNetworkPolicyPeer,
  type K8sNetworkPolicyPort,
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
  test("resolveDaemonImage and buildDaemonCommand configure Rust node-daemon for blob-cache, node-proxy, and snapshot-proxy", () => {
    expect(resolveDaemonImage("", "123.dkr.ecr.us-west-2.amazonaws.com/sbx-images")).toBe(
      "123.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-node-daemon",
    )
    expect(resolveDaemonImage("  123.dkr.ecr.us-west-2.amazonaws.com/custom:v2  ", "ignored")).toBe(
      "123.dkr.ecr.us-west-2.amazonaws.com/custom:v2",
    )
    expect(() => resolveDaemonImage("", "  ")).toThrow()
    expect(buildDaemonCommand("blob-cache")).toEqual([NODE_DAEMON_BIN, "blob-cache", "/etc/sbx-cache-cfg/config.json"])
    expect(buildDaemonCommand("node-proxy")).toEqual([NODE_DAEMON_BIN, "node-proxy", "/etc/sbx-node-proxy-cfg/config.json"])
    expect(buildDaemonCommand("snapshot-proxy")).toEqual([
      NODE_DAEMON_BIN,
      "snapshot-proxy",
      "/etc/sbx-snapshot-cfg/config.json",
    ])
  })
})

describe("infra/nitro/spec.ts NetworkPolicy builders and K8s/VPC-CNI policy matrix", () => {
  test("parseFencedApps parses, deduplicates, and rejects invalid nitro app names", () => {
    expect(parseFencedApps("")).toEqual([])
    expect(parseFencedApps(" ,  , ")).toEqual([])
    expect(parseFencedApps("sbx-previews")).toEqual(["sbx-previews"])
    expect(parseFencedApps("sbx-previews, sbx-other, sbx-previews")).toEqual(["sbx-previews", "sbx-other"])
    expect(() => parseFencedApps("Bad_App")).toThrow(/SBX_FENCED_APPS/)
    expect(() => parseFencedApps("a".repeat(22))).toThrow(/SBX_FENCED_APPS/)
  })

  test("buildNamespaceSandboxFrom uses matchLabels for 1 app and In matchExpression for multiple apps", () => {
    expect(() => buildNamespaceSandboxFrom("sbx", [], ["sandbox"])).toThrow()
    expect(buildNamespaceSandboxFrom("sbx", ["sbx"], ["sandbox", "standby"])).toEqual({
      namespaceSelector: { matchLabels: { "kubernetes.io/metadata.name": "sbx" } },
      podSelector: {
        matchLabels: { "sbxctl.dev/app": "sbx" },
        matchExpressions: [{ key: "sbxctl.dev/role", operator: "In", values: ["sandbox", "standby"] }],
      },
    })
    expect(buildNamespaceSandboxFrom("sbx", ["sbx", "sbx-previews", "sbx"], ["sandbox", "standby", "snapshot"])).toEqual({
      namespaceSelector: { matchLabels: { "kubernetes.io/metadata.name": "sbx" } },
      podSelector: {
        matchExpressions: [
          { key: "sbxctl.dev/app", operator: "In", values: ["sbx", "sbx-previews"] },
          { key: "sbxctl.dev/role", operator: "In", values: ["sandbox", "standby", "snapshot"] },
        ],
      },
    })
  })

  test("buildSandboxIsolationSpec, buildSandboxPublicEgressSpec, and daemon ingress builders cover all roles and CIDRs", () => {
    const sysLabels = { "sbxctl.dev/app": "sbx", "sbxctl.dev/tier": "system" }
    const npLabels = { ...sysLabels, "sbxctl.dev/role": "node-proxy" }
    const spLabels = { ...sysLabels, "sbxctl.dev/role": "snapshot-proxy" }
    const bcLabels = { ...sysLabels, "sbxctl.dev/role": "blob-cache" }

    const isoWithCache = buildSandboxIsolationSpec({
      targetApp: "sbx-previews",
      vpcCidr: "10.77.0.0/16",
      systemNamespaceName: "sbx-system",
      systemLabels: sysLabels,
      nodeProxyLabels: npLabels,
      snapshotProxyLabels: spLabels,
      includeBlobCache: true,
    })
    expect(isoWithCache.egress).toHaveLength(5)
    expect(JSON.stringify(isoWithCache)).not.toContain("0.0.0.0/0")
    expect(
      buildSandboxIsolationSpec({
        targetApp: "sbx-previews",
        vpcCidr: "10.77.0.0/16",
        systemNamespaceName: "sbx-system",
        systemLabels: sysLabels,
        nodeProxyLabels: npLabels,
        snapshotProxyLabels: spLabels,
        includeBlobCache: false,
      }).egress,
    ).toHaveLength(4)

    expect(buildSandboxPublicEgressSpec("sbx-previews").egress[0]?.to[0]?.ipBlock?.except).toContain("127.0.0.0/8")
    expect(buildBlobCachePolicySpec({ appNamespace: "sbx", apps: ["sbx", "sbx-previews"], systemLabels: sysLabels, cacheLabels: bcLabels, controlCidr: "" }).ingress).toHaveLength(1)
    expect(buildBlobCachePolicySpec({ appNamespace: "sbx", apps: ["sbx", "sbx-previews"], systemLabels: sysLabels, cacheLabels: bcLabels, controlCidr: "10.77.2.141/32" }).ingress).toHaveLength(2)
    expect(buildSnapshotProxyPolicySpec({ appNamespace: "sbx", apps: ["sbx"], snapshotProxyLabels: spLabels, controlCidr: "" }).ingress).toHaveLength(1)
    expect(buildSnapshotProxyPolicySpec({ appNamespace: "sbx", apps: ["sbx"], snapshotProxyLabels: spLabels, controlCidr: "10.77.2.141/32" }).ingress).toHaveLength(2)
    expect(buildNodeProxyPolicySpec({ appNamespace: "sbx", apps: ["sbx"], nodeProxyLabels: npLabels, controlCidr: "" }).ingress).toHaveLength(1)
    expect(buildNodeProxyPolicySpec({ appNamespace: "sbx", apps: ["sbx"], nodeProxyLabels: npLabels, controlCidr: "10.77.2.141/32" }).ingress).toHaveLength(2)
  })

  test("K8s NetworkPolicy traffic matrix enforces tenant/admin/IMDS isolation and avoids aws-network-policy-agent 0.0.0.0/0 DNS merge collision", () => {
    const parseIpv4 = (ip: string): number => {
      const parts = ip.split(".").map(Number)
      return ((parts[0]! << 24) | (parts[1]! << 16) | (parts[2]! << 8) | parts[3]!) >>> 0
    }
    const ipInCidr = (ip: string, cidr: string): boolean => {
      const [net, rawMask] = cidr.split("/")
      const prefix = Number(rawMask)
      const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
      return (parseIpv4(ip) & mask) >>> 0 === (parseIpv4(net!) & mask) >>> 0
    }
    const matchesSelector = (labels: Readonly<Record<string, string>>, sel?: K8sLabelSelector): boolean => {
      if (!sel) return true
      for (const [k, v] of Object.entries(sel.matchLabels ?? {})) if (labels[k] !== v) return false
      for (const expr of sel.matchExpressions ?? []) {
        const val = labels[expr.key]
        if (expr.operator === "In" && (!val || !expr.values.includes(val))) return false
        if (expr.operator === "NotIn" && val !== undefined && expr.values.includes(val)) return false
      }
      return true
    }

    interface SimEndpoint {
      readonly ip: string
      readonly pod?: { readonly namespace: string; readonly labels: Readonly<Record<string, string>> }
    }
    interface SimPolicy {
      readonly name: string
      readonly namespace: string
      readonly spec: {
        readonly podSelector: K8sLabelSelector
        readonly policyTypes: ReadonlyArray<"Ingress" | "Egress">
        readonly ingress?: ReadonlyArray<{ readonly from?: ReadonlyArray<K8sNetworkPolicyPeer>; readonly ports?: ReadonlyArray<K8sNetworkPolicyPort> }>
        readonly egress?: ReadonlyArray<{ readonly to?: ReadonlyArray<K8sNetworkPolicyPeer>; readonly ports?: ReadonlyArray<K8sNetworkPolicyPort> }>
      }
    }

    const peerMatches = (policyNs: string, peer: K8sNetworkPolicyPeer, target: SimEndpoint): boolean => {
      if (peer.ipBlock) {
        if (!ipInCidr(target.ip, peer.ipBlock.cidr)) return false
        return !(peer.ipBlock.except ?? []).some((ex) => ipInCidr(target.ip, ex))
      }
      if (!target.pod) return false
      if (peer.namespaceSelector) {
        if (!matchesSelector({ "kubernetes.io/metadata.name": target.pod.namespace }, peer.namespaceSelector)) return false
      } else if (target.pod.namespace !== policyNs) {
        return false
      }
      return matchesSelector(target.pod.labels, peer.podSelector)
    }

    const dirAllows = (policies: ReadonlyArray<SimPolicy>, dir: "Ingress" | "Egress", subject: SimEndpoint, peer: SimEndpoint, proto: "TCP" | "UDP", port: number): boolean => {
      if (!subject.pod) return true
      const matching = policies.filter(
        (p) => p.namespace === subject.pod!.namespace && p.spec.policyTypes.includes(dir) && matchesSelector(subject.pod!.labels, p.spec.podSelector),
      )
      if (matching.length === 0) return true
      return matching.some((p) => {
        const rules = dir === "Ingress" ? (p.spec.ingress ?? []) : (p.spec.egress ?? [])
        return rules.some((rule) => {
          const portOk = !rule.ports?.length || rule.ports.some((rp) => rp.protocol === proto && rp.port === port)
          if (!portOk) return false
          const peers = (dir === "Ingress"
            ? (rule as { readonly from?: ReadonlyArray<Parameters<typeof peerMatches>[1]> }).from
            : (rule as { readonly to?: ReadonlyArray<Parameters<typeof peerMatches>[1]> }).to)
          if (!peers?.length) return true
          return peers.some((pr) => peerMatches(p.namespace, pr, peer))
        })
      })
    }

    const buildPolicies = (controlCidr: string, includeBlobCache: boolean): SimPolicy[] => {
      const sysLabels = { "sbxctl.dev/app": "sbx", "sbxctl.dev/tier": "system" }
      const npLabels = { ...sysLabels, "sbxctl.dev/role": "node-proxy" }
      const spLabels = { ...sysLabels, "sbxctl.dev/role": "snapshot-proxy" }
      const bcLabels = { ...sysLabels, "sbxctl.dev/role": "blob-cache" }
      const apps = ["sbx", "sbx-previews"]
      return [
        { name: "sbx-sandbox-isolation", namespace: "sbx", spec: buildSandboxIsolationSpec({ targetApp: "sbx", vpcCidr: "10.77.0.0/16", systemNamespaceName: "sbx-system", systemLabels: sysLabels, nodeProxyLabels: npLabels, snapshotProxyLabels: spLabels, includeBlobCache }) },
        { name: "sbx-sandbox-public-egress", namespace: "sbx", spec: buildSandboxPublicEgressSpec("sbx") },
        { name: "sbx-previews-fence", namespace: "sbx", spec: buildSandboxIsolationSpec({ targetApp: "sbx-previews", vpcCidr: "10.77.0.0/16", systemNamespaceName: "sbx-system", systemLabels: sysLabels, nodeProxyLabels: npLabels, snapshotProxyLabels: spLabels, includeBlobCache }) },
        { name: "sbx-previews-public-egress", namespace: "sbx", spec: buildSandboxPublicEgressSpec("sbx-previews") },
        { name: "sbx-node-proxy", namespace: "sbx-system", spec: buildNodeProxyPolicySpec({ appNamespace: "sbx", apps, nodeProxyLabels: npLabels, controlCidr }) },
        { name: "sbx-snapshot-proxy", namespace: "sbx-system", spec: buildSnapshotProxyPolicySpec({ appNamespace: "sbx", apps, snapshotProxyLabels: spLabels, controlCidr }) },
        ...(includeBlobCache ? [{ name: "sbx-blob-cache", namespace: "sbx-system", spec: buildBlobCachePolicySpec({ appNamespace: "sbx", apps, systemLabels: sysLabels, cacheLabels: bcLabels, controlCidr }) }] : []),
      ]
    }

    const policies = buildPolicies("10.77.2.141/32", true)

    // AWS VPC CNI `aws-network-policy-agent` collision guard: no egress rule permitting port 53 may omit `to` or use 0.0.0.0/0.
    for (const policy of policies) {
      for (const rule of policy.spec.egress ?? []) {
        const allowsDns = rule.ports?.some((rp) => rp.port === 53)
        if (!allowsDns) continue
        expect(rule.to?.length ?? 0).toBeGreaterThan(0)
        for (const peer of rule.to ?? []) {
          expect(peer.ipBlock?.cidr).not.toBe("0.0.0.0/0")
        }
      }
    }

    const trafficAllowed = (ps: ReadonlyArray<SimPolicy>, src: SimEndpoint, dst: SimEndpoint, proto: "TCP" | "UDP", port: number) =>
      dirAllows(ps, "Egress", src, dst, proto, port) && dirAllows(ps, "Ingress", dst, src, proto, port)

    const sbxSandbox: SimEndpoint = { ip: "10.77.1.10", pod: { namespace: "sbx", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "sandbox" } } }
    const sbxStandby: SimEndpoint = { ip: "10.77.1.11", pod: { namespace: "sbx", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "standby" } } }
    const sbxEgressOnly: SimEndpoint = { ip: "10.77.1.12", pod: { namespace: "sbx", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "sandbox", "sbxctl.dev/egress": "only" } } }
    const prevSandbox: SimEndpoint = { ip: "10.77.1.20", pod: { namespace: "sbx", labels: { "sbxctl.dev/app": "sbx-previews", "sbxctl.dev/role": "sandbox" } } }
    const prevStandby: SimEndpoint = { ip: "10.77.1.21", pod: { namespace: "sbx", labels: { "sbxctl.dev/app": "sbx-previews", "sbxctl.dev/role": "standby" } } }
    const sbxCompanion: SimEndpoint = { ip: "10.77.1.30", pod: { namespace: "sbx", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "helper" } } }
    const nodeProxy: SimEndpoint = { ip: "10.77.2.58", pod: { namespace: "sbx-system", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/tier": "system", "sbxctl.dev/role": "node-proxy" } } }
    const snapProxy: SimEndpoint = { ip: "10.77.2.59", pod: { namespace: "sbx-system", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/tier": "system", "sbxctl.dev/role": "snapshot-proxy" } } }
    const blobCache: SimEndpoint = { ip: "10.77.2.56", pod: { namespace: "sbx-system", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/tier": "system", "sbxctl.dev/role": "blob-cache" } } }
    const controlPlane: SimEndpoint = { ip: "10.77.2.141" }
    const clusterDns: SimEndpoint = { ip: "172.20.0.10" }
    const vpcNodeDns: SimEndpoint = { ip: "10.77.1.53" }
    const awsDns: SimEndpoint = { ip: "169.254.169.253" }
    const imds: SimEndpoint = { ip: "169.254.169.254" }
    const publicIp: SimEndpoint = { ip: "93.184.216.34" }

    // Allowed paths
    for (const sb of [sbxSandbox, sbxStandby, prevSandbox, prevStandby]) {
      for (const dns of [clusterDns, vpcNodeDns, awsDns]) {
        expect(trafficAllowed(policies, sb, dns, "UDP", 53)).toBe(true)
        expect(trafficAllowed(policies, sb, dns, "TCP", 53)).toBe(true)
      }
      expect(trafficAllowed(policies, sb, publicIp, "TCP", 443)).toBe(true)
      expect(trafficAllowed(policies, sb, nodeProxy, "TCP", 8443)).toBe(true)
      expect(trafficAllowed(policies, sb, nodeProxy, "TCP", 8444)).toBe(true)
      expect(trafficAllowed(policies, sb, snapProxy, "TCP", 8080)).toBe(true)
      expect(trafficAllowed(policies, sb, blobCache, "TCP", 8081)).toBe(true)
      expect(trafficAllowed(policies, nodeProxy, sb, "TCP", 19222)).toBe(true)
    }
    expect(trafficAllowed(policies, controlPlane, nodeProxy, "TCP", 8082)).toBe(true)
    expect(trafficAllowed(policies, controlPlane, nodeProxy, "TCP", 8445)).toBe(true)
    expect(trafficAllowed(policies, controlPlane, snapProxy, "TCP", 8081)).toBe(true)
    expect(trafficAllowed(policies, controlPlane, blobCache, "TCP", 8081)).toBe(true)
    expect(trafficAllowed(policies, sbxSandbox, sbxCompanion, "TCP", 8080)).toBe(true)

    // Denied paths: IMDS, control plane, private/CGNAT/loopback CIDRs, daemon admin/gateway ports, cross/same-sandbox ports, egress=only
    for (const sb of [sbxSandbox, prevSandbox]) {
      expect(trafficAllowed(policies, sb, imds, "TCP", 80)).toBe(false)
      expect(trafficAllowed(policies, sb, controlPlane, "TCP", 8321)).toBe(false)
      for (const priv of ["10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "127.0.0.1"]) {
        expect(trafficAllowed(policies, sb, { ip: priv }, "TCP", 443)).toBe(false)
      }
      expect(trafficAllowed(policies, sb, nodeProxy, "TCP", 8082)).toBe(false)
      expect(trafficAllowed(policies, sb, nodeProxy, "TCP", 8445)).toBe(false)
      expect(trafficAllowed(policies, sb, snapProxy, "TCP", 8081)).toBe(false)
    }
    expect(trafficAllowed(policies, sbxSandbox, prevSandbox, "TCP", 19222)).toBe(false)
    expect(trafficAllowed(policies, sbxSandbox, prevSandbox, "TCP", 9933)).toBe(false)
    expect(trafficAllowed(policies, sbxSandbox, sbxStandby, "TCP", 19222)).toBe(false)
    expect(trafficAllowed(policies, prevSandbox, sbxCompanion, "TCP", 8080)).toBe(false)
    expect(trafficAllowed(policies, sbxEgressOnly, publicIp, "TCP", 443)).toBe(false)
    expect(trafficAllowed(policies, sbxEgressOnly, clusterDns, "UDP", 53)).toBe(true)

    // Without controlCidr, controlPlane cannot reach daemon admin/gateway ports directly; without blobCache, port 8081 egress is closed.
    const noControlNoCache = buildPolicies("", false)
    expect(trafficAllowed(noControlNoCache, controlPlane, nodeProxy, "TCP", 8082)).toBe(false)
    expect(trafficAllowed(noControlNoCache, controlPlane, nodeProxy, "TCP", 8445)).toBe(false)
    expect(trafficAllowed(noControlNoCache, controlPlane, snapProxy, "TCP", 8081)).toBe(false)
    expect(trafficAllowed(noControlNoCache, sbxSandbox, blobCache, "TCP", 8081)).toBe(false)
  })
})

describe("infra/nitro/alchemy.run.ts & infra/control/alchemy.run.ts wiring regressions", () => {
  test("preserves main baseline, x509.ts import, shared DaemonSets, NetworkPolicies, PodIdentity ordering, and Agent Gateway SG rules", () => {
    const src = readFileSync(join(REPO_ROOT, "infra", "nitro", "alchemy.run.ts"), "utf8")
    const specSrc = readFileSync(join(REPO_ROOT, "infra", "nitro", "spec.ts"), "utf8")
    const controlSrc = readFileSync(join(REPO_ROOT, "infra", "control", "alchemy.run.ts"), "utf8")
    expect(src).not.toContain('"pods/proxy"')
    expect(src).not.toContain("blob-cache.py")
    expect(src).not.toContain("node-proxy.py")
    expect(src).not.toContain("python:3.12-slim-trixie")
    expect(src).not.toContain("snapshot-daemon.py")
    expect(src).not.toContain("sbx_daemon_lib.py")
    expect(src).not.toContain('"k8s-app": "kube-dns"')
    for (const token of [
      'from "./spec.ts"', 'from "../../src/providers/nitro/x509.ts"', "secretsmanager:DeleteSecret",
      'buildDaemonCommand("blob-cache")', 'buildDaemonCommand("node-proxy")', 'buildDaemonCommand("snapshot-proxy")',
      "buildBlobCachePolicySpec", "buildSnapshotProxyPolicySpec", "buildNodeProxyPolicySpec", "buildSandboxIsolationSpec", "buildSandboxPublicEgressSpec",
      "parseFencedApps", "FENCED_APPS", "Fence-${fencedApp}", "FencePublicEgress-${fencedApp}",
      'resources: ["nodes"], verbs: ["get", "list", "watch"]', 'const systemNamespaceName = `${app}-system`',
      '"SystemNamespace"', '"SystemControlRole"', '"SystemControlRoleBinding"', '"SnapshotProxy"', '"NodeProxy"', '"BlobCache"',
      "buildSystemControlRoleRules", "CONTROL_PRINCIPALS", "systemNamespace: systemNamespaceName",
      "node-proxy-auth", "snapshot-proxy-auth", "agent-master", "egress-ca", "egress-ca-pub", "agent-gateway",
      "sandbox-isolation", "runAsNonRoot: true", 'updateStrategy: { type: "OnDelete" }',
      'const snapshotProxyConfigName = `${snapshotProxyName}-cfg-v2`',
      'limits: { memory: "1536Mi" }',
      'internalTrafficPolicy: "Local"', 'const VPC_CIDR = "10.77.0.0/16"',
      "snapshotPodIdentity.associationId",
      "vpcId: network.vpcId", "privateSubnetIds: network.privateSubnetIds",
      "clusterSecurityGroupId: cluster.resourcesVpcConfig.clusterSecurityGroupId",
    ]) {
      expect(src).toContain(token)
    }
    for (const token of [
      '["sandbox", "standby"]', '["sandbox", "standby", "snapshot"]',
      'policyTypes: ["Ingress", "Egress"]', '"172.20.0.10/32"', '"169.254.169.253/32"',
      '{ protocol: "UDP", port: 53 }', '{ protocol: "TCP", port: 53 }', '"127.0.0.0/8"',
    ]) {
      expect(specSrc).toContain(token)
    }
    // PodIdentityAssociation ordering + hard dependency edge before SnapshotProxy DaemonSet
    const snapAcctIdx = src.indexOf('manifest("SnapshotAccount"')
    const snapRoleIdx = src.indexOf('AWS.IAM.Role("SnapshotRole"')
    const podIdIdx = src.indexOf('AWS.EKS.PodIdentityAssociation("SnapshotPodIdentity"')
    const snapProxyIdx = src.indexOf('manifest("SnapshotProxy"')
    expect(snapAcctIdx).toBeGreaterThan(-1)
    expect(snapRoleIdx).toBeGreaterThan(snapAcctIdx)
    expect(podIdIdx).toBeGreaterThan(snapRoleIdx)
    expect(snapProxyIdx).toBeGreaterThan(podIdIdx)

    // System SAs and DaemonSets live strictly in systemNamespace (never sandbox `namespace`)
    for (const id of ["SidecarAccount", "SnapshotAccount", "BlobCache", "SnapshotProxy", "NodeProxy"]) {
      const start = src.indexOf(`manifest("${id}"`)
      expect(start).toBeGreaterThan(-1)
      const slice = src.slice(start, start + 350)
      expect(slice).toContain("namespace: systemNamespace")
      expect(slice).not.toMatch(/\bnamespace,\s/)
    }

    for (const token of ["SBX_CONTROL_AGENT_PORT", "LetInAgentGw", "LetInNodeProxyAdmin", "LetInSnapshotAdmin", "referencedGroupId: group.groupId"]) {
      expect(controlSrc).toContain(token)
    }
  })
})

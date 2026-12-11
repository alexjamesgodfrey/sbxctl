/**
 * The recommended GCP setup for an sbxctl control plane (`sbx serve`), as an Alchemy stack.
 *
 * A control plane is an `sbx` that runs where a team's credentials are, so that people need only
 * a sign-in. This makes, once per team, somewhere for it to run and a way to reach it:
 *
 *   - one Compute Engine VM, in a private subnet with Cloud NAT, that runs `sbx serve` with the
 *     team's profile. It has no public IP: an operator gets a shell with Identity-Aware Proxy.
 *   - a service account for the VM: what the profile's provider, state and knowledge store need
 *     in GCP (Secret Manager secrets, Cloud Storage buckets, IAM roles).
 *   - a Global External HTTPS Load Balancer in front, with a reserved IPv4 address, HTTP->HTTPS
 *     redirect and a Google-managed TLS certificate (or a Certificate Manager wildcard map for
 *     `[gateway]`).
 *
 * Nothing here is about one sandbox provider. The profile decides that: its configuration is
 * read from a file on the machine that deploys (SBX_CONTROL_CONFIG) and put in Secret Manager.
 *
 *   SBX_CONTROL_CONFIG=../team/config.toml SBX_CONTROL_DOMAIN=sbx.example.com bun alchemy deploy --stage sbx
 *
 * sbxctl itself does not depend on Alchemy: `sbx serve` runs on any machine that is always on.
 */
import * as GCP from "@alchemy.run/gcp"
import * as Alchemy from "alchemy"
import * as Output from "alchemy/Output"
import * as Config from "effect/Config"
import * as Effect from "effect/Effect"
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { basename, resolve } from "node:path"
import { gzipSync } from "node:zlib"

/** What its resources are called, and labeled with. */
const NAME = Config.String("SBX_CONTROL_NAME").pipe(Config.withDefault("sbx-control"))
/** The profile's configuration, as a file on this machine: `config.toml` or `sbxctl.config.ts`. */
const CONFIG = Config.String("SBX_CONTROL_CONFIG")
/** The DNS name for the control plane, such as "sbx.example.com". Required for Google-managed TLS. */
const DOMAIN = Config.String("SBX_CONTROL_DOMAIN")
/** Provision a Certificate Manager wildcard cert covering `domain` and `*.domain` for `[gateway]`. */
const WILDCARD = Config.Boolean("SBX_CONTROL_WILDCARD").pipe(Config.withDefault(false))
/** Optional Cloud DNS managed zone name in this project for automatic A/CNAME records. */
const DNS_ZONE = Config.String("SBX_CONTROL_DNS_ZONE").pipe(Config.withDefault(""))
/** Which sbxctl it runs: a commit, a tag or a branch of SBX_CONTROL_SBXCTL_REPO. */
const SBXCTL = Config.String("SBX_CONTROL_SBXCTL").pipe(Config.withDefault("main"))
const SBXCTL_REPO = Config.String("SBX_CONTROL_SBXCTL_REPO").pipe(Config.withDefault("https://github.com/alexjamesgodfrey/sbxctl.git"))
const BUN = Config.String("SBX_CONTROL_BUN").pipe(Config.withDefault("1.4.4"))
/** Compute Engine zone (default `<region>-a`). */
const ZONE = Config.String("SBX_CONTROL_ZONE").pipe(Config.withDefault(""))
/** Machine type (`t2a-*`, `c4a-*`, `n4a-*` use Debian 12 arm64; others x86_64). */
const MACHINE = Config.String("SBX_CONTROL_MACHINE").pipe(Config.withDefault("e2-medium"))
/** Persistent data disk size in GiB (`/var/lib/sbx`). */
const DISK_GIB = Config.Number("SBX_CONTROL_DISK_GIB").pipe(Config.withDefault(80))
/** Project IAM roles for the VM service account, comma-separated (e.g. roles/datastore.user). */
const ROLES = Config.String("SBX_CONTROL_ROLES").pipe(Config.withDefault(""))
/** Secret Manager secret IDs or full paths the VM may read, comma-separated. */
const READ_SECRETS = Config.String("SBX_CONTROL_READ_SECRETS").pipe(Config.withDefault(""))
/** GCS bucket names the VM may read and write, comma-separated. */
const BUCKETS = Config.String("SBX_CONTROL_BUCKETS").pipe(Config.withDefault(""))
/** Environment for `sbx serve`, as NAME=VALUE with commas between. Never a secret. */
const ENVIRONMENT = Config.String("SBX_CONTROL_ENV").pipe(Config.withDefault(""))
/** Existing VPC network and subnetwork (`selfLink` or path), to run in an existing network. */
const NETWORK = Config.String("SBX_CONTROL_NETWORK").pipe(Config.withDefault(""))
const SUBNET = Config.String("SBX_CONTROL_SUBNET").pipe(Config.withDefault(""))

const PORT = 8321

const list = (text: string) =>
  text
    .split(",")
    .map((one) => one.trim())
    .filter(Boolean)

const req = <Req>(output: Output.Output<string | undefined, Req>, label: string): Output.Output<string, Req> =>
  Output.map(output, (value) => {
    if (!value) throw new Error(`${label} was not returned by GCP`)
    return value
  })

const serviceAccountId = (name: string): string => {
  if (name.length >= 6 && name.length <= 30) return name
  if (name.length < 6) return `${name}-ctl`.slice(0, 30)
  const suffix = createHash("sha256").update(name).digest("hex").slice(0, 6)
  return `${name.slice(0, 23).replace(/-+$/, "")}-${suffix}`
}

export default Alchemy.Stack(
  "sbx-control-gcp",
  { providers: GCP.providers(), state: GCP.state({ name: "sbx" }) },
  Effect.gen(function* () {
    const { project, region } = yield* GCP.GcpEnvironment.current.pipe(Effect.orDie)

    const name = (yield* NAME).trim()
    if (!/^[a-z][a-z0-9-]{0,40}$/.test(name)) {
      return yield* Effect.die(new Error(`SBX_CONTROL_NAME must match ^[a-z][a-z0-9-]{0,40}$, not ${JSON.stringify(name)}`))
    }
    const labels = { "sbxctl-control": name }

    const configPath = resolve(yield* CONFIG)
    const config = readFileSync(configPath, "utf8")
    const configName = basename(configPath).endsWith(".ts") ? "sbxctl.config.ts" : "config.toml"

    const domain = (yield* DOMAIN).trim().toLowerCase().replace(/\.$/, "")
    if (!domain || !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(domain)) {
      return yield* Effect.die(new Error(`SBX_CONTROL_DOMAIN must be a DNS name (Google-managed TLS certificates require a domain), not ${JSON.stringify(domain)}`))
    }

    const wildcard = yield* WILDCARD
    const dnsZone = (yield* DNS_ZONE).trim()
    const sbxctl = yield* SBXCTL
    const repo = yield* SBXCTL_REPO
    const bun = yield* BUN
    const zone = (yield* ZONE).trim() || `${region}-a`
    const machineType = (yield* MACHINE).trim()
    const diskGib = yield* DISK_GIB
    if (!Number.isInteger(diskGib) || diskGib < 10) {
      return yield* Effect.die(new Error(`SBX_CONTROL_DISK_GIB must be an integer >= 10, not ${diskGib}`))
    }

    const environment = list(yield* ENVIRONMENT)
    for (const line of environment) {
      if (!/^[A-Za-z_][A-Za-z0-9_]*=[^\s"'\\$`]*$/.test(line)) {
        return yield* Effect.die(new Error(`SBX_CONTROL_ENV: ${line} is not NAME=VALUE (no spaces or quotes)`))
      }
    }
    const hasEnvKey = (key: string) => environment.some((line) => line.startsWith(`${key}=`))
    const effectiveEnv = [
      ...(hasEnvKey("SBX_SANDBOX_CONTROL_URL") ? [] : [`SBX_SANDBOX_CONTROL_URL=https://${domain}`]),
      ...(hasEnvKey("SBX_CONTROL_PUBLIC_URL") ? [] : [`SBX_CONTROL_PUBLIC_URL=https://${domain}`]),
      ...environment,
    ]

    const givenNetwork = (yield* NETWORK).trim()
    const givenSubnet = (yield* SUBNET).trim()
    if (Boolean(givenNetwork) !== Boolean(givenSubnet)) {
      return yield* Effect.die(new Error("SBX_CONTROL_NETWORK and SBX_CONTROL_SUBNET go together: a VPC network and its private subnetwork"))
    }

    // ---------------------------------------------------------------- APIs

    for (const [id, service] of [
      ["ComputeApi", "compute.googleapis.com"],
      ["SecretManagerApi", "secretmanager.googleapis.com"],
      ["IamApi", "iam.googleapis.com"],
      ["IapApi", "iap.googleapis.com"],
      ...(wildcard ? ([["CertManagerApi", "certificatemanager.googleapis.com"]] as const) : []),
      ...(dnsZone ? ([["DnsApi", "dns.googleapis.com"]] as const) : []),
    ] as const) {
      yield* GCP.ServiceUsage.ProjectService(id, { service, disableOnDestroy: false })
    }

    // ---------------------------------------------------------------- network

    const vpc = givenNetwork
      ? undefined
      : yield* GCP.Compute.Network("Network", {
          networkName: name,
          description: `${name}: sbxctl control plane VPC`,
          autoCreateSubnetworks: false,
        })
    const networkLink: Alchemy.Input<string> = vpc ? req(vpc.selfLink, "Network.selfLink") : givenNetwork

    const subnet = givenSubnet
      ? undefined
      : yield* GCP.Compute.Subnetwork("Subnet", {
          subnetworkName: `${name}-subnet`,
          region,
          network: networkLink,
          ipCidrRange: "10.78.0.0/24",
          privateIpGoogleAccess: true,
        })
    const subnetLink: Alchemy.Input<string> = subnet ? req(subnet.selfLink, "Subnetwork.selfLink") : givenSubnet

    if (!givenNetwork) {
      yield* GCP.Compute.Router("Router", {
        routerName: `${name}-router`,
        region,
        network: networkLink,
        nats: [
          {
            name: `${name}-nat`,
            sourceSubnetworkIpRangesToNat: "ALL_SUBNETWORKS_ALL_IP_RANGES",
            natIpAllocateOption: "AUTO_ONLY",
          },
        ],
      })
    }

    yield* GCP.Compute.Firewall("AllowLb", {
      firewallName: `${name}-allow-lb`,
      network: networkLink,
      description: `${name}: allow Google Cloud HTTP(S) load balancer and health checks`,
      direction: "INGRESS",
      allowed: [{ protocol: "tcp", ports: [String(PORT)] }],
      sourceRanges: ["130.211.0.0/22", "35.191.0.0/16"],
      targetTags: [name],
    })

    yield* GCP.Compute.Firewall("AllowIapSsh", {
      firewallName: `${name}-allow-iap-ssh`,
      network: networkLink,
      description: `${name}: allow operator SSH through Identity-Aware Proxy`,
      direction: "INGRESS",
      allowed: [{ protocol: "tcp", ports: ["22"] }],
      sourceRanges: ["35.235.240.0/20"],
      targetTags: [name],
    })

    // ---------------------------------------------------------------- identity & release

    const serviceAccount = yield* GCP.IAM.ServiceAccount("ServiceAccount", {
      accountId: serviceAccountId(name),
      displayName: `${name} (sbxctl control plane)`,
      description: "sbxctl control plane: what sbx does in GCP for the people signed in to it",
    })
    const member = Output.interpolate`serviceAccount:${serviceAccount.email}`

    const releaseSecretId = `${name}-release`
    const release = yield* GCP.SecretManager.Secret("Release", {
      secretId: releaseSecretId,
      value: JSON.stringify({
        sbxctl,
        repo,
        configName,
        config: gzipSync(config).toString("base64"),
        environment: effectiveEnv,
      }),
      labels,
    })

    yield* GCP.IAM.Member("ReleaseAccess", {
      kind: "secretmanager.secret",
      name: release.name,
      role: "roles/secretmanager.secretAccessor",
      member,
    })

    for (const [index, secret] of list(yield* READ_SECRETS).entries()) {
      const fullSecret = secret.startsWith("projects/") ? secret : `projects/${project}/secrets/${secret}`
      yield* GCP.IAM.Member(`ReadSecret${index}`, {
        kind: "secretmanager.secret",
        name: fullSecret,
        role: "roles/secretmanager.secretAccessor",
        member,
      })
    }

    for (const [index, bucket] of list(yield* BUCKETS).entries()) {
      yield* GCP.IAM.Member(`BucketAccess${index}`, {
        kind: "storage.bucket",
        name: bucket,
        role: "roles/storage.objectUser",
        member,
      })
    }

    for (const [index, role] of list(yield* ROLES).entries()) {
      yield* GCP.IAM.Member(`ProjectRole${index}`, {
        kind: "project",
        name: project,
        role,
        member,
      })
    }

    // ---------------------------------------------------------------- VM & persistent disk

    const disk = yield* GCP.Compute.Disk("Disk", {
      diskName: `${name}-data`,
      zone,
      type: "pd-balanced",
      sizeGb: diskGib,
      labels,
    })

    const environmentOf = "HOME=/var/lib/sbx/home SBX_CONFIG_DIR=/etc/sbx SBX_STATE_DIR=/var/lib/sbx/state SBX_NO_PIN=1 SBXCTL_PROG=sbx"
    const pathEnv = "PATH=/opt/bun/bin:/usr/local/bin:/usr/bin:/bin"
    const serveUnit = [
      "[Unit]",
      "Description=sbxctl control plane (sbx serve)",
      "After=network-online.target docker.service",
      "Wants=network-online.target",
      "[Service]",
      "User=sbx",
      `Environment=${environmentOf}`,
      `Environment=GOOGLE_CLOUD_PROJECT=${project} GOOGLE_CLOUD_REGION=${region} ${pathEnv}`,
      "EnvironmentFile=-/etc/sbx/env",
      `ExecStart=/opt/bun/bin/bun /opt/sbxctl/src/cli.ts serve --host 0.0.0.0 --port ${PORT}`,
      "Restart=always",
      "RestartSec=3",
      "[Install]",
      "WantedBy=multi-user.target",
    ].join("\n")

    const releaseAccessUrl = `https://secretmanager.googleapis.com/v1/projects/${project}/secrets/${releaseSecretId}/versions/latest:access`
    const applyScript = [
      "#!/bin/bash",
      `# ${name}: bring this VM to what its stack says it runs (${releaseSecretId}).`,
      "set -euo pipefail",
      `export HOME=/root ${pathEnv}`,
      'token=$(curl -fsS -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token" | jq -r .access_token)',
      `want=$(curl -fsS -H "Authorization: Bearer $token" "${releaseAccessUrl}" | jq -r .payload.data | base64 -d)`,
      'mark=$(printf %s "$want" | sha256sum | cut -d" " -f1)',
      '[ "$(cat /opt/sbx-release 2>/dev/null || true)" != "$mark" ] || exit 0',
      'field() { printf %s "$want" | jq -r "$1"; }',
      "repo=$(field .repo)",
      "sbxctl=$(field .sbxctl)",
      '[ -d /opt/sbxctl/.git ] || git clone --quiet "$repo" /opt/sbxctl',
      'git -C /opt/sbxctl remote set-url origin "$repo"',
      "git -C /opt/sbxctl fetch --quiet --tags origin",
      'git -C /opt/sbxctl checkout --quiet --detach "origin/$sbxctl" 2>/dev/null || git -C /opt/sbxctl checkout --quiet --detach "$sbxctl"',
      "(cd /opt/sbxctl && bun install --frozen-lockfile --silent)",
      "install -d -o sbx -g sbx /etc/sbx",
      "cfg_name=$(field .configName)",
      'field .config | base64 -d | gunzip > "/etc/sbx/$cfg_name.new"',
      'mv "/etc/sbx/$cfg_name.new" "/etc/sbx/$cfg_name"',
      'for other in config.toml sbxctl.config.ts; do [ "$other" = "$cfg_name" ] || rm -f "/etc/sbx/$other"; done',
      "field '.environment[]' > /etc/sbx/env",
      "chown -R sbx:sbx /etc/sbx",
      'printf %s "$mark" > /opt/sbx-release',
      "systemctl restart sbx-serve",
    ].join("\n")

    const applyUnit = [
      "[Unit]",
      "Description=sbxctl control plane: what it is to run",
      "[Service]",
      "Type=oneshot",
      "ExecStart=/usr/local/bin/sbx-control-apply",
    ].join("\n")

    const applyTimer = [
      "[Unit]",
      "Description=sbxctl control plane: look at what it is to run, every minute",
      "[Timer]",
      "OnBootSec=20s",
      "OnUnitActiveSec=60s",
      "[Install]",
      "WantedBy=timers.target",
    ].join("\n")

    const shellWrapper = [
      "#!/bin/sh",
      "set -f",
      `exec sudo -u sbx env ${environmentOf} GOOGLE_CLOUD_PROJECT=${project} GOOGLE_CLOUD_REGION=${region} ${pathEnv} $(cat /etc/sbx/env 2>/dev/null) /opt/bun/bin/bun /opt/sbxctl/src/cli.ts "$@"`,
    ].join("\n")

    const writeFileCmd = (content: string, to: string, mode = "644") =>
      `echo ${Buffer.from(`${content}\n`).toString("base64")} | base64 -d > ${to} && chmod ${mode} ${to}`

    const startupScript = [
      "#!/bin/bash",
      "set -euxo pipefail",
      `# sbxctl's control plane ${name}`,
      "export HOME=/root",
      "DATA_DEV=/dev/disk/by-id/google-data",
      'for _ in $(seq 1 90); do [ -e "$DATA_DEV" ] && break; sleep 2; done',
      '[ -e "$DATA_DEV" ] || { echo "the data disk $DATA_DEV never came"; exit 1; }',
      'blkid "$DATA_DEV" >/dev/null 2>&1 || mkfs.ext4 -F -q "$DATA_DEV"',
      "install -d /var/lib/sbx",
      'mountpoint -q /var/lib/sbx || mount "$DATA_DEV" /var/lib/sbx',
      'UUID=$(blkid -s UUID -o value "$DATA_DEV")',
      'grep -qF "UUID=$UUID " /etc/fstab || echo "UUID=$UUID /var/lib/sbx ext4 defaults,nofail 0 2" >> /etc/fstab',
      "if ! command -v jq >/dev/null 2>&1 || ! command -v git >/dev/null 2>&1 || ! command -v docker >/dev/null 2>&1 || ! command -v unzip >/dev/null 2>&1; then",
      "  DEBIAN_FRONTEND=noninteractive apt-get update -qq",
      "  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends git curl jq unzip ca-certificates tar gzip docker.io",
      "fi",
      "install -d /var/lib/sbx/docker /etc/docker",
      `echo '{"data-root":"/var/lib/sbx/docker"}' > /etc/docker/daemon.json`,
      "systemctl enable --now docker",
      "id -u sbx >/dev/null 2>&1 || useradd --system --home-dir /var/lib/sbx/home --shell /sbin/nologin sbx",
      "usermod -aG docker sbx",
      "install -d -o sbx -g sbx /var/lib/sbx/home /var/lib/sbx/state",
      "chown -R sbx:sbx /var/lib/sbx/home /var/lib/sbx/state",
      "if [ ! -x /usr/local/bin/kubectl ]; then",
      "  arch=$(uname -m); case $arch in aarch64) arch=arm64 ;; x86_64) arch=amd64 ;; esac",
      '  curl -fsSL -o /usr/local/bin/kubectl "https://dl.k8s.io/release/$(curl -fsSL https://dl.k8s.io/release/stable.txt)/bin/linux/$arch/kubectl" && chmod 755 /usr/local/bin/kubectl',
      "fi",
      `if [ ! -x /opt/bun/bin/bun ]; then curl -fsSL https://bun.sh/install | BUN_INSTALL=/opt/bun bash -s "bun-v${bun}"; fi`,
      writeFileCmd(shellWrapper, "/usr/local/bin/sbx", "755"),
      writeFileCmd(applyScript, "/usr/local/bin/sbx-control-apply", "755"),
      writeFileCmd(serveUnit, "/etc/systemd/system/sbx-serve.service"),
      writeFileCmd(applyUnit, "/etc/systemd/system/sbx-control-apply.service"),
      writeFileCmd(applyTimer, "/etc/systemd/system/sbx-control-apply.timer"),
      "systemctl daemon-reload",
      "systemctl enable sbx-serve",
      "systemctl enable --now sbx-control-apply.timer",
      "/usr/local/bin/sbx-control-apply || true",
    ].join("\n")

    const isArm = /^(t2a|c4a|n4a)-/.test(machineType)
    const sourceImage = isArm
      ? "projects/debian-cloud/global/images/family/debian-12-arm64"
      : "projects/debian-cloud/global/images/family/debian-12"

    const instance = yield* GCP.Compute.Instance("Instance", {
      instanceName: name,
      zone,
      machineType,
      sourceImage,
      diskSizeGb: 20,
      bootDiskType: "pd-balanced",
      network: networkLink,
      subnetwork: subnetLink,
      associatePublicIp: false,
      tags: [name],
      serviceAccount: serviceAccount.email,
      oauthScopes: ["https://www.googleapis.com/auth/cloud-platform"],
      attachedDisks: [
        {
          source: req(disk.selfLink, "Disk.selfLink"),
          deviceName: "data",
          mode: "READ_WRITE",
        },
      ],
      metadata: {
        "startup-script": startupScript,
      },
      shieldedInstanceConfig: {
        enableSecureBoot: true,
        enableVtpm: true,
        enableIntegrityMonitoring: true,
      },
      labels,
    })

    // ---------------------------------------------------------------- load balancer & TLS

    const group = yield* GCP.Compute.InstanceGroup("Group", {
      instanceGroupName: name,
      zone,
      network: networkLink,
      namedPorts: [{ name: "http", port: PORT }],
      instances: [req(instance.selfLink, "Instance.selfLink")],
    })

    const health = yield* GCP.Compute.HealthCheck("Health", {
      healthCheckName: name,
      type: "HTTP",
      checkIntervalSec: 10,
      timeoutSec: 5,
      healthyThreshold: 2,
      unhealthyThreshold: 3,
      httpHealthCheck: { port: PORT, requestPath: "/healthz" },
    })

    const backend = yield* GCP.Compute.BackendService("Backend", {
      name,
      protocol: "HTTP",
      loadBalancingScheme: "EXTERNAL_MANAGED",
      portName: "http",
      timeoutSec: 3600,
      enableCDN: false,
      connectionDrainingTimeoutSec: 30,
      healthChecks: [req(health.selfLink, "Health.selfLink")],
      backends: [
        {
          group: req(group.selfLink, "Group.selfLink"),
          balancingMode: "UTILIZATION",
          capacityScaler: 1.0,
        },
      ],
    })

    const urlMap = yield* GCP.Compute.UrlMap("UrlMap", {
      urlMapName: name,
      defaultService: req(backend.selfLink, "Backend.selfLink"),
    })

    const ip = yield* GCP.Compute.GlobalAddress("Address", {
      addressName: name,
      ipVersion: "IPV4",
      networkTier: "PREMIUM",
      labels,
    })
    const address = req(ip.address, "GlobalAddress.address")

    let dnsAuth: GCP.CertificateManager.DnsAuthorization | undefined
    let httpsProxy: GCP.Compute.TargetHttpsProxy
    if (wildcard) {
      dnsAuth = yield* GCP.CertificateManager.DnsAuthorization("DnsAuth", {
        dnsAuthorizationId: `${name}-auth`,
        domain,
        labels,
      })
      const cert = yield* GCP.CertificateManager.Certificate("WildcardCert", {
        certificateId: `${name}-cert`,
        type: "MANAGED",
        managed: {
          domains: [domain, `*.${domain}`],
          dnsAuthorizations: [dnsAuth.name],
        },
        labels,
      })
      const certMap = yield* GCP.CertificateManager.CertificateMap("CertMap", {
        certificateMapId: `${name}-map`,
        labels,
      })
      yield* GCP.CertificateManager.CertificateMapEntry("CertEntryApex", {
        certificateMap: certMap.name,
        certificateMapEntryId: `${name}-apex`,
        certificates: [cert.name],
        hostname: domain,
        labels,
      })
      yield* GCP.CertificateManager.CertificateMapEntry("CertEntryWildcard", {
        certificateMap: certMap.name,
        certificateMapEntryId: `${name}-wildcard`,
        certificates: [cert.name],
        hostname: `*.${domain}`,
        labels,
      })
      yield* GCP.CertificateManager.CertificateMapEntry("CertEntryPrimary", {
        certificateMap: certMap.name,
        certificateMapEntryId: `${name}-primary`,
        certificates: [cert.name],
        matcher: "PRIMARY",
        labels,
      })
      httpsProxy = yield* GCP.Compute.TargetHttpsProxy("HttpsProxy", {
        targetHttpsProxyName: name,
        urlMap: req(urlMap.selfLink, "UrlMap.selfLink"),
        certificateMap: Output.interpolate`//certificatemanager.googleapis.com/${certMap.name}`,
        httpKeepAliveTimeoutSec: 600,
      })
    } else {
      const sslCert = yield* GCP.Compute.SslCertificate("Certificate", {
        sslCertificateName: `${name}-cert`,
        type: "MANAGED",
        managed: { domains: [domain] },
      })
      httpsProxy = yield* GCP.Compute.TargetHttpsProxy("HttpsProxy", {
        targetHttpsProxyName: name,
        urlMap: req(urlMap.selfLink, "UrlMap.selfLink"),
        sslCertificates: [req(sslCert.selfLink, "SslCertificate.selfLink")],
        httpKeepAliveTimeoutSec: 600,
      })
    }

    yield* GCP.Compute.GlobalForwardingRule("HttpsRule", {
      forwardingRuleName: `${name}-https`,
      target: req(httpsProxy.selfLink, "TargetHttpsProxy.selfLink"),
      ipAddress: address,
      ipProtocol: "TCP",
      portRange: "443",
      loadBalancingScheme: "EXTERNAL_MANAGED",
      networkTier: "PREMIUM",
      labels,
    })

    const redirectMap = yield* GCP.Compute.UrlMap("HttpRedirect", {
      urlMapName: `${name}-http-redirect`,
      defaultUrlRedirect: {
        httpsRedirect: true,
        redirectResponseCode: "MOVED_PERMANENTLY_DEFAULT",
        stripQuery: false,
      },
    })
    const httpProxy = yield* GCP.Compute.TargetHttpProxy("HttpProxy", {
      targetHttpProxyName: `${name}-http`,
      urlMap: req(redirectMap.selfLink, "HttpRedirect.selfLink"),
    })
    yield* GCP.Compute.GlobalForwardingRule("HttpRule", {
      forwardingRuleName: `${name}-http`,
      target: req(httpProxy.selfLink, "TargetHttpProxy.selfLink"),
      ipAddress: address,
      ipProtocol: "TCP",
      portRange: "80",
      loadBalancingScheme: "EXTERNAL_MANAGED",
      networkTier: "PREMIUM",
      labels,
    })

    if (dnsZone) {
      yield* GCP.DNS.ResourceRecordSet("DnsApex", {
        managedZone: dnsZone,
        name: `${domain}.`,
        type: "A",
        ttl: 300,
        rrdatas: [address],
      })
      if (wildcard && dnsAuth) {
        yield* GCP.DNS.ResourceRecordSet("DnsWildcard", {
          managedZone: dnsZone,
          name: `*.${domain}.`,
          type: "A",
          ttl: 300,
          rrdatas: [address],
        })
        yield* GCP.DNS.ResourceRecordSet("DnsValidation", {
          managedZone: dnsZone,
          name: req(dnsAuth.dnsResourceRecordName, "DnsAuthorization.dnsResourceRecordName"),
          type: req(dnsAuth.dnsResourceRecordType, "DnsAuthorization.dnsResourceRecordType"),
          ttl: 300,
          rrdatas: [req(dnsAuth.dnsResourceRecordData, "DnsAuthorization.dnsResourceRecordData")],
        })
      }
    }

    return {
      /** `[profiles.P.control] url`: what a person's machine is given. */
      url: `https://${domain}`,
      /** Reserved global IPv4 address of the HTTPS Load Balancer. */
      ip: address,
      /** Service account email the VM runs as: grant it access to external resources if needed. */
      serviceAccount: serviceAccount.email,
      /** GCE instance name. */
      instance: instance.instanceName,
      /** GCE zone where the instance runs. */
      zone: instance.zone,
      /** Operator shell command over Identity-Aware Proxy. */
      ssh: Output.interpolate`gcloud compute ssh ${instance.instanceName} --zone ${instance.zone} --tunnel-through-iap`,
      ...(dnsAuth
        ? {
            dnsValidation: {
              name: dnsAuth.dnsResourceRecordName,
              type: dnsAuth.dnsResourceRecordType,
              data: dnsAuth.dnsResourceRecordData,
            },
          }
        : {}),
    }
  }),
)

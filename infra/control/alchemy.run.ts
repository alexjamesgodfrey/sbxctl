/**
 * The recommended AWS setup for an sbxctl control plane (`sbx serve`), as an Alchemy stack.
 *
 * A control plane is an `sbx` that runs where a team's credentials are, so that people need only
 * a sign-in. This makes, once per team, somewhere for it to run and a way to reach it:
 *
 *   - one small EC2 instance, in a private subnet, that runs `sbx serve` with the team's profile.
 *     It has no address on the internet and no ssh: an operator gets a shell with Session Manager.
 *   - a role for the instance: what the profile's own provider does in the account, and nothing a
 *     person's sign-in could not ask of it. Which policies that is is the profile's to say
 *     (SBX_CONTROL_POLICIES): for a profile whose sandboxes run on Modal it is reading one secret.
 *   - a CloudFront distribution in front, which is the HTTPS address people's machines use. It
 *     reaches the instance inside the VPC (a VPC origin), so nothing else can.
 *
 * Nothing here is about one sandbox provider. The profile decides that: its configuration is
 * read from a file on the machine that deploys (SBX_CONTROL_CONFIG) and put on the instance. It
 * holds no secret: a profile names secrets, it never contains them.
 *
 *   SBX_CONTROL_CONFIG=../team/config.toml bun alchemy deploy --stage sbx
 *
 * sbxctl itself does not depend on Alchemy: `sbx serve` runs on any machine that is always on.
 */
import * as AWS from "@alchemy.run/aws"
import * as Alchemy from "alchemy"
import * as Output from "alchemy/Output"
import * as Config from "effect/Config"
import * as Effect from "effect/Effect"
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { basename, resolve } from "node:path"
import { gzipSync } from "node:zlib"

/** What its resources are called, and tagged with. */
const NAME = Config.String("SBX_CONTROL_NAME").pipe(Config.withDefault("sbx-control"))
/** The profile's configuration, as a file on this machine: a `config.toml`, or config as code
 * (`sbxctl.config.ts`, or a repo's `.sbxctl/config.ts`). It becomes the instance's own. */
const CONFIG = Config.String("SBX_CONTROL_CONFIG")
/** Which sbxctl it runs: a commit, a tag or a branch of SBX_CONTROL_SBXCTL_REPO. */
const SBXCTL = Config.String("SBX_CONTROL_SBXCTL").pipe(Config.withDefault("main"))
const SBXCTL_REPO = Config.String("SBX_CONTROL_SBXCTL_REPO").pipe(Config.withDefault("https://github.com/alexjamesgodfrey/sbxctl.git"))
/** Managed policies for the instance's role, by ARN, with commas between: what the profile's
 * provider does in the account (for the nitro provider, the `usersPolicy` of infra/nitro). */
const POLICIES = Config.String("SBX_CONTROL_POLICIES").pipe(Config.withDefault(""))
/** Environment for `sbx serve`, as NAME=VALUE with commas between: what the profile's
 * configuration reads from its environment, if anything. Never a secret. */
const ENVIRONMENT = Config.String("SBX_CONTROL_ENV").pipe(Config.withDefault(""))
/** A private subnet (one with a way out, such as a NAT gateway) and its VPC, to run it in a
 * network there is already. Without them the stack makes a small network of its own. */
const SUBNET = Config.String("SBX_CONTROL_SUBNET").pipe(Config.withDefault(""))
const VPC = Config.String("SBX_CONTROL_VPC").pipe(Config.withDefault(""))
/** Security groups that have to let the instance in on 443, by id, with commas between: a
 * cluster's own, where the cluster's address is a private one inside the VPC the instance is in. */
const LET_IN = Config.String("SBX_CONTROL_LET_IN").pipe(Config.withDefault(""))
/** arm64 by default: it builds sandbox images for the nitro provider's nodes, which are arm64. */
const INSTANCE = Config.String("SBX_CONTROL_INSTANCE").pipe(Config.withDefault("t4g.medium"))
const BUN = Config.String("SBX_CONTROL_BUN").pipe(Config.withDefault("1.4.4"))

/** GiB of its data disk: Docker's images, and what sbx notes. */
const DISK_GIB = Config.Number("SBX_CONTROL_DISK_GIB").pipe(Config.withDefault(80))

/** The port `sbx serve` listens on, inside the VPC only. */
const PORT = 8321
/** Where the data disk is attached. */
const DISK = "/dev/sdf"

const list = (text: string) => text.split(",").map((one) => one.trim()).filter(Boolean)

export default Alchemy.Stack(
  "sbx-control",
  { providers: AWS.providers(), state: AWS.state({ name: "sbx" }) },
  Effect.gen(function* () {
    const { region } = yield* AWS.AWSEnvironment.current
    const name = yield* NAME
    const tags = { "sbxctl.dev/control": name }

    const configPath = resolve(yield* CONFIG)
    const config = readFileSync(configPath, "utf8")
    // The instance reads it as its own configuration: code as sbxctl.config.ts, else config.toml.
    const configName = basename(configPath).endsWith(".ts") ? "sbxctl.config.ts" : "config.toml"
    const sbxctl = yield* SBXCTL
    const repo = yield* SBXCTL_REPO
    const bun = yield* BUN
    const environment = list(yield* ENVIRONMENT)
    for (const line of environment) if (!/^[A-Za-z_][A-Za-z0-9_]*=[^\s"'\\$`]*$/.test(line)) return yield* Effect.die(new Error(`SBX_CONTROL_ENV: ${line} is not NAME=VALUE (no spaces or quotes)`))

    // ---------------------------------------------------------------- where it runs

    const subnet = yield* SUBNET
    const vpc = yield* VPC
    if (Boolean(subnet) !== Boolean(vpc)) return yield* Effect.die(new Error("SBX_CONTROL_SUBNET and SBX_CONTROL_VPC go together: a private subnet, and the VPC it is in"))
    const network = subnet ? undefined : yield* AWS.EC2.Network("Network", { cidrBlock: "10.78.0.0/24", availabilityZones: 1, nat: "single" })
    const vpcId = network ? network.vpcId : (vpc as AWS.EC2.VpcId)
    const subnetId = network ? network.privateSubnetIds[0]! : (subnet as AWS.EC2.SubnetId)

    // Only CloudFront reaches it, and only on the one port. Out, it reaches what sbx needs.
    const group = yield* AWS.EC2.SecurityGroup("Access", {
      vpcId,
      description: `${name}: sbx serve, reached by CloudFront only`,
      ingress: [{ ipProtocol: "tcp", fromPort: PORT, toPort: PORT, prefixListId: AWS.EC2.managedPrefixListId("com.amazonaws.global.cloudfront.origin-facing"), description: "CloudFront" }],
      egress: [{ ipProtocol: "-1", cidrIpv4: "0.0.0.0/0", description: "the provider, the issuer, package downloads" }],
      tags,
    })

    // What it reaches inside the VPC that would not let it in by itself: a cluster, say.
    for (const [index, groupId] of list(yield* LET_IN).entries()) {
      yield* AWS.EC2.SecurityGroupRule(`LetIn${index}`, {
        groupId: groupId as AWS.EC2.SecurityGroupId,
        type: "ingress",
        ipProtocol: "tcp",
        fromPort: 443,
        toPort: 443,
        referencedGroupId: group.groupId,
        description: `${name}: sbxctl's control plane`,
      })
    }

    // What it may do in the account: what the profile's provider needs, as the profile says, and
    // Session Manager, which is how an operator gets a shell on it.
    const role = yield* AWS.IAM.Role("Role", {
      roleName: name,
      description: "sbxctl's control plane: what sbx does in the account for the people signed in to it",
      assumeRolePolicyDocument: { Version: "2012-10-17", Statement: [{ Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: ["sts:AssumeRole"] }] },
      managedPolicyArns: ["arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore", ...list(yield* POLICIES)],
      tags,
    })
    const profile = yield* AWS.IAM.InstanceProfile("Profile", { instanceProfileName: name, roleName: role.roleName, tags })

    // What the instance does on its first boot. A change here makes a new instance. What is worth
    // keeping is on a disk of its own, which the next instance is given: the images Docker built,
    // and what sbx noted. The sandboxes themselves are in the profile's state provider.
    const unit = [
      "[Unit]",
      "Description=sbxctl control plane (sbx serve)",
      "After=network-online.target docker.service",
      "Wants=network-online.target",
      "[Service]",
      "User=sbx",
      "Environment=HOME=/var/lib/sbx/home SBX_CONFIG_DIR=/etc/sbx SBX_STATE_DIR=/var/lib/sbx/state SBX_NO_PIN=1 SBXCTL_PROG=sbx",
      `Environment=AWS_REGION=${region} AWS_DEFAULT_REGION=${region} PATH=/opt/bun/bin:/usr/local/bin:/usr/bin:/bin`,
      ...environment.map((line) => `Environment=${line}`),
      `ExecStart=/opt/bun/bin/bun /opt/sbxctl/src/cli.ts serve --host 0.0.0.0 --port ${PORT}`,
      "Restart=always",
      "RestartSec=3",
      "[Install]",
      "WantedBy=multi-user.target",
    ].join("\n")
    const userData = [
      "#!/bin/bash",
      "set -euxo pipefail",
      `# sbxctl's control plane ${name}: sbxctl ${sbxctl}, configuration ${createHash("sha256").update(config).digest("hex").slice(0, 12)}`,
      "export HOME=/root",
      "dnf install -y -q git docker tar gzip unzip xfsprogs",
      // Its data disk is attached a moment after the instance starts. New, it is formatted; one
      // that an earlier instance had is used as it is.
      `for _ in $(seq 1 120); do [ -e ${DISK} ] && break; sleep 5; done`,
      `[ -e ${DISK} ] || { echo "the data disk ${DISK} never came"; exit 1; }`,
      `blkid ${DISK} >/dev/null 2>&1 || mkfs.xfs -q ${DISK}`,
      `install -d /var/lib/sbx && mount ${DISK} /var/lib/sbx`,
      `echo "UUID=$(blkid -s UUID -o value ${DISK}) /var/lib/sbx xfs defaults,nofail 0 2" >> /etc/fstab`,
      "install -d /var/lib/sbx/docker /etc/docker",
      `echo '{"data-root":"/var/lib/sbx/docker"}' > /etc/docker/daemon.json`,
      "systemctl enable --now docker",
      "useradd --system --home-dir /var/lib/sbx/home --shell /sbin/nologin sbx",
      "usermod -aG docker sbx",
      "install -d -o sbx -g sbx /var/lib/sbx/home /var/lib/sbx/state",
      "chown -R sbx:sbx /var/lib/sbx/home /var/lib/sbx/state",
      "arch=$(uname -m); case $arch in aarch64) arch=arm64 ;; x86_64) arch=amd64 ;; esac",
      // kubectl, for a profile whose sandboxes run on a cluster.
      'curl -fsSL -o /usr/local/bin/kubectl "https://dl.k8s.io/release/$(curl -fsSL https://dl.k8s.io/release/stable.txt)/bin/linux/$arch/kubectl" && chmod 755 /usr/local/bin/kubectl',
      `curl -fsSL https://bun.sh/install | BUN_INSTALL=/opt/bun bash -s "bun-v${bun}"`,
      `git clone --quiet ${repo} /opt/sbxctl && git -C /opt/sbxctl checkout --quiet --detach ${sbxctl}`,
      "cd /opt/sbxctl && /opt/bun/bin/bun install --frozen-lockfile --silent",
      // A person on the instance (through Session Manager) runs the same sbx the service does.
      "printf '%s\\n' '#!/bin/sh' 'exec sudo -u sbx env HOME=/var/lib/sbx/home SBX_CONFIG_DIR=/etc/sbx SBX_STATE_DIR=/var/lib/sbx/state SBX_NO_PIN=1 SBXCTL_PROG=sbx AWS_REGION=" + region + " PATH=/opt/bun/bin:/usr/local/bin:/usr/bin:/bin " + environment.join(" ") + " /opt/bun/bin/bun /opt/sbxctl/src/cli.ts \"$@\"' > /usr/local/bin/sbx && chmod 755 /usr/local/bin/sbx",
      // Its own: sbx keeps what it reads back about a profile next to the configuration.
      "install -d -o sbx -g sbx /etc/sbx",
      `echo ${gzipSync(config).toString("base64")} | base64 -d | gunzip > /etc/sbx/${configName}`,
      "chown -R sbx:sbx /etc/sbx",
      `echo ${Buffer.from(unit).toString("base64")} | base64 -d > /etc/systemd/system/sbx-serve.service`,
      "systemctl daemon-reload",
      "systemctl enable --now sbx-serve",
    ].join("\n")

    const instance = yield* AWS.EC2.Instance("Instance", {
      // The latest Amazon Linux 2023, for the instance type's architecture.
      imageId: `resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-${/^[a-z]+\d+g[a-z]*\./.test(yield* INSTANCE) ? "arm64" : "x86_64"}`,
      instanceType: yield* INSTANCE,
      subnetId,
      securityGroupIds: [group.groupId],
      instanceProfileName: profile.instanceProfileName,
      associatePublicIpAddress: false,
      // Its role's credentials only by the newer way, and never from inside a container on it.
      metadataOptions: { httpTokens: "required", httpPutResponseHopLimit: 1 },
      userData,
      tags: { ...tags, Name: name },
    })

    // Docker's images (a sandbox image is several GB) and sbx's own notes: more than the
    // instance's own small disk holds, and kept when the instance is made anew.
    const disk = yield* AWS.EC2.Volume("Disk", { availabilityZone: instance.availabilityZone as unknown as string, size: yield* DISK_GIB, volumeType: "gp3", encrypted: true, tags: { ...tags, Name: `${name}-data` } })
    yield* AWS.EC2.VolumeAttachment("DiskAttached", { volumeId: disk.volumeId, instanceId: instance.instanceId, device: DISK })

    // ---------------------------------------------------------------- how it is reached

    const origin = yield* AWS.CloudFront.VpcOrigin("Origin", { name, arn: instance.instanceArn, httpPort: PORT, originProtocolPolicy: "http-only", tags })
    const distribution = yield* AWS.CloudFront.Distribution("Address", {
      comment: `${name}: sbxctl's control plane`,
      origins: [
        {
          id: "sbx",
          domainName: instance.privateDnsName,
          // A wake takes minutes and says something every ten seconds: a minute of silence is long.
          vpcOriginConfig: { vpcOriginId: origin.vpcOriginId, originReadTimeout: "60 seconds", originKeepaliveTimeout: "60 seconds" },
        },
      ],
      // Alchemy's own defaults for a behaviour are what this wants: nothing is ever cached, every
      // method is allowed, and everything a client sends reaches the origin, its sign-in too.
      defaultCacheBehavior: { targetOriginId: "sbx", viewerProtocolPolicy: "https-only" },
      tags,
    })

    return {
      /** `[profiles.P.control] url`: what a person's machine is given. */
      url: Output.interpolate`https://${distribution.domainName}`,
      /** What it is in the account: give it what the profile's provider asks of a person (for the
       * nitro provider, an entry on the cluster: SBX_USERS of infra/nitro). */
      role: role.roleArn,
      /** `aws ssm start-session --target <this>`: a shell on it, where `sbx` is the service's own. */
      instance: instance.instanceId,
    }
  }),
)

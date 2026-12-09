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
 *     reaches the instance inside the VPC (a VPC origin), so nothing else can; by way of a small
 *     load balancer there, so that the address stays the same when the instance is made anew.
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
/** Secrets of Secrets Manager it may read, by name, with commas between: what the profile's own
 * secret provider holds for its sandbox providers (a Modal token, say). */
const READ_SECRETS = Config.String("SBX_CONTROL_READ_SECRETS").pipe(Config.withDefault(""))
/** Environment for `sbx serve`, as NAME=VALUE with commas between: what the profile's
 * configuration reads from its environment, if anything. Never a secret. */
const ENVIRONMENT = Config.String("SBX_CONTROL_ENV").pipe(Config.withDefault(""))
/** A private subnet (one with a way out, such as a NAT gateway) and its VPC, to run it in a
 * network there is already. Without them the stack makes a small network of its own. */
const SUBNET = Config.String("SBX_CONTROL_SUBNET").pipe(Config.withDefault(""))
const VPC = Config.String("SBX_CONTROL_VPC").pipe(Config.withDefault(""))
/** Security groups that have to let the instance in on 443 and node daemon ports (8082/8445/8081),
 * by id, with commas between: a cluster's own, where the cluster's address is a private one inside
 * the VPC the instance is in. */
const LET_IN = Config.String("SBX_CONTROL_LET_IN").pipe(Config.withDefault(""))
/** Node-proxy agent gateway TCP port opened alongside 443 on SBX_CONTROL_LET_IN security groups
 * (0 disables it). */
const AGENT_PORT = Config.Number("SBX_CONTROL_AGENT_PORT").pipe(Config.withDefault(8082))
const NODE_PROXY_ADMIN_PORT = 8445
const SNAPSHOT_ADMIN_PORT = 8081
/** A name of your own for its address, such as "sbx.example.com": in a Route 53 zone of this
 * account that has it (the zone is found by name), where its certificate is validated and its
 * record made. "" keeps CloudFront's own name, which works all the same. */
const DOMAIN = Config.String("SBX_CONTROL_DOMAIN").pipe(Config.withDefault(""))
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
    const { accountId, region } = yield* AWS.AWSEnvironment.current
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

    // Only CloudFront reaches it, and only on the one port: CloudFront reaches the load balancer,
    // and the load balancer the instance. Out, the instance reaches what sbx needs.
    const front = yield* AWS.EC2.SecurityGroup("Front", {
      vpcId,
      description: `${name}: the way in, from CloudFront only`,
      ingress: [{ ipProtocol: "tcp", fromPort: PORT, toPort: PORT, prefixListId: AWS.EC2.managedPrefixListId("com.amazonaws.global.cloudfront.origin-facing"), description: "CloudFront" }],
      egress: [{ ipProtocol: "tcp", fromPort: PORT, toPort: PORT, cidrIpv4: "0.0.0.0/0", description: "the instance" }],
      tags,
    })
    const group = yield* AWS.EC2.SecurityGroup("Access", {
      vpcId,
      description: `${name}: sbx serve, reached through its load balancer only`,
      ingress: [{ ipProtocol: "tcp", fromPort: PORT, toPort: PORT, referencedGroupId: front.groupId, description: "its load balancer" }],
      egress: [{ ipProtocol: "-1", cidrIpv4: "0.0.0.0/0", description: "the provider, the issuer, package downloads" }],
      tags,
    })

    const agentPort = yield* AGENT_PORT
    if (!Number.isInteger(agentPort) || agentPort < 0 || agentPort > 65535) {
      return yield* Effect.die(new Error(`SBX_CONTROL_AGENT_PORT must be an integer between 0 and 65535, not ${agentPort}`))
    }

    // What it reaches inside the VPC that would not let it in by itself: a cluster, say.
    for (const [index, groupId] of list(yield* LET_IN).entries()) {
      yield* AWS.EC2.SecurityGroupRule(`LetIn${index}`, {
        groupId: groupId as AWS.EC2.SecurityGroupId,
        type: "ingress",
        ipProtocol: "tcp",
        fromPort: 443,
        toPort: 443,
        referencedGroupId: group.groupId,
        description: `${name} (sbxctl control plane)`,
      })
      if (agentPort > 0 && agentPort !== 443) {
        yield* AWS.EC2.SecurityGroupRule(`LetInAgentGw${index}`, {
          groupId: groupId as AWS.EC2.SecurityGroupId,
          type: "ingress",
          ipProtocol: "tcp",
          fromPort: agentPort,
          toPort: agentPort,
          referencedGroupId: group.groupId,
          description: `${name} (sbxctl agent gateway)`,
        })
      }
      yield* AWS.EC2.SecurityGroupRule(`LetInNodeProxyAdmin${index}`, {
        groupId: groupId as AWS.EC2.SecurityGroupId,
        type: "ingress",
        ipProtocol: "tcp",
        fromPort: NODE_PROXY_ADMIN_PORT,
        toPort: NODE_PROXY_ADMIN_PORT,
        referencedGroupId: group.groupId,
        description: `${name} (sbxctl node-proxy admin)`,
      })
      yield* AWS.EC2.SecurityGroupRule(`LetInSnapshotAdmin${index}`, {
        groupId: groupId as AWS.EC2.SecurityGroupId,
        type: "ingress",
        ipProtocol: "tcp",
        fromPort: SNAPSHOT_ADMIN_PORT,
        toPort: SNAPSHOT_ADMIN_PORT,
        referencedGroupId: group.groupId,
        description: `${name} (sbxctl snapshot-proxy admin)`,
      })
    }

    // What it runs: which sbxctl, and the profile's configuration. The instance looks at this
    // every minute and brings itself to it, so that a new version or a changed configuration
    // takes a deploy of seconds and a restart of the service, not a new instance.
    const releaseName = `/${name}/release`
    yield* AWS.SSM.Parameter("Release", {
      name: releaseName,
      description: `${name}: which sbxctl it runs, and the profile's configuration`,
      value: JSON.stringify({ sbxctl, repo, configName, config: gzipSync(config).toString("base64"), environment }),
      // More than 4 KB of it is kept all the same (a long configuration).
      tier: "Intelligent-Tiering",
      tags,
    })

    // What it may do in the account: what the profile's provider needs, as the profile says;
    // reading what it is to run; and Session Manager, which is how an operator gets a shell on it.
    const readSecrets = list(yield* READ_SECRETS)
    const role = yield* AWS.IAM.Role("Role", {
      roleName: name,
      description: "sbxctl's control plane: what sbx does in the account for the people signed in to it",
      assumeRolePolicyDocument: { Version: "2012-10-17", Statement: [{ Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: ["sts:AssumeRole"] }] },
      managedPolicyArns: ["arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore", ...list(yield* POLICIES)],
      inlinePolicies: {
        ...(readSecrets.length
          ? {
              secrets: {
                Version: "2012-10-17",
                Statement: [{ Effect: "Allow", Action: ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"], Resource: readSecrets.map((name) => `arn:aws:secretsmanager:${region}:${accountId}:secret:${name}-*`) }],
              },
            }
          : {}),
        release: { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: ["ssm:GetParameter"], Resource: [`arn:aws:ssm:${region}:${accountId}:parameter${releaseName}`] }] },
        // Putting itself behind its load balancer, which it finds by name.
        behind: {
          Version: "2012-10-17",
          Statement: [
            { Effect: "Allow", Action: ["elasticloadbalancing:DescribeTargetGroups"], Resource: ["*"] },
            { Effect: "Allow", Action: ["elasticloadbalancing:RegisterTargets"], Resource: [`arn:aws:elasticloadbalancing:${region}:${accountId}:targetgroup/${name}/*`] },
          ],
        },
        // Taking its data disk, which it finds by name: only a disk and an instance of this
        // control plane, by their tag.
        disk: {
          Version: "2012-10-17",
          Statement: [
            { Effect: "Allow", Action: ["ec2:DescribeVolumes"], Resource: ["*"] },
            {
              Effect: "Allow",
              Action: ["ec2:AttachVolume", "ec2:DetachVolume"],
              Resource: [`arn:aws:ec2:${region}:${accountId}:volume/*`, `arn:aws:ec2:${region}:${accountId}:instance/*`],
              Condition: { StringEquals: { "aws:ResourceTag/sbxctl.dev/control": name } },
            },
          ],
        },
      },
      tags,
    })
    const profile = yield* AWS.IAM.InstanceProfile("Profile", { instanceProfileName: name, roleName: role.roleName, tags })

    // What the instance does on its first boot: the tools, its data disk, and the two things
    // that keep it going (below). A change here makes a new instance, which is given the same
    // data disk: the images Docker built, and what sbx noted. The sandboxes themselves are in the
    // profile's state provider.
    const environmentOf = "HOME=/var/lib/sbx/home SBX_CONFIG_DIR=/etc/sbx SBX_STATE_DIR=/var/lib/sbx/state SBX_NO_PIN=1 SBXCTL_PROG=sbx"
    const path = "PATH=/opt/bun/bin:/usr/local/bin:/usr/bin:/bin"
    const serve = [
      "[Unit]",
      "Description=sbxctl control plane (sbx serve)",
      "After=network-online.target docker.service",
      "Wants=network-online.target",
      "[Service]",
      "User=sbx",
      `Environment=${environmentOf}`,
      `Environment=AWS_REGION=${region} AWS_DEFAULT_REGION=${region} ${path}`,
      // What the profile's configuration reads from its environment (SBX_CONTROL_ENV).
      "EnvironmentFile=-/etc/sbx/env",
      `ExecStart=/opt/bun/bin/bun /opt/sbxctl/src/cli.ts serve --host 0.0.0.0 --port ${PORT}`,
      "Restart=always",
      "RestartSec=3",
      "[Install]",
      "WantedBy=multi-user.target",
    ].join("\n")
    // Brings the instance to what the stack says it runs. Nothing is done when it already is.
    const apply = [
      "#!/bin/bash",
      `# ${name}: bring this instance to what its stack says it runs (the parameter ${releaseName}).`,
      "set -euo pipefail",
      `export HOME=/root ${path}`,
      // Once after each boot: behind its load balancer, which is how it is reached.
      "if [ ! -e /run/sbx-behind ]; then",
      '  token=$(curl -fsS -X PUT -H "X-aws-ec2-metadata-token-ttl-seconds: 60" http://169.254.169.254/latest/api/token)',
      '  id=$(curl -fsS -H "X-aws-ec2-metadata-token: $token" http://169.254.169.254/latest/meta-data/instance-id)',
      `  targets=$(aws elbv2 describe-target-groups --region ${region} --names ${name} --query 'TargetGroups[0].TargetGroupArn' --output text)`,
      `  aws elbv2 register-targets --region ${region} --target-group-arn "$targets" --targets "Id=$id" && touch /run/sbx-behind`,
      "fi",
      `want=$(aws ssm get-parameter --region ${region} --name ${releaseName} --query Parameter.Value --output text)`,
      "mark=$(printf %s \"$want\" | sha256sum | cut -d' ' -f1)",
      '[ "$(cat /opt/sbx-release 2>/dev/null || true)" != "$mark" ] || exit 0',
      'field() { printf %s "$want" | jq -r "$1"; }',
      "repo=$(field .repo)",
      "sbxctl=$(field .sbxctl)",
      '[ -d /opt/sbxctl/.git ] || git clone --quiet "$repo" /opt/sbxctl',
      'git -C /opt/sbxctl remote set-url origin "$repo"',
      "git -C /opt/sbxctl fetch --quiet --tags origin",
      // A branch as the remote has it now; else a commit or a tag.
      'git -C /opt/sbxctl checkout --quiet --detach "origin/$sbxctl" 2>/dev/null || git -C /opt/sbxctl checkout --quiet --detach "$sbxctl"',
      "(cd /opt/sbxctl && bun install --frozen-lockfile --silent)",
      // Its own: sbx keeps what it reads back about a profile next to the configuration.
      "install -d -o sbx -g sbx /etc/sbx",
      "name=$(field .configName)",
      'field .config | base64 -d | gunzip > "/etc/sbx/$name.new"',
      'mv "/etc/sbx/$name.new" "/etc/sbx/$name"',
      'for other in config.toml sbxctl.config.ts; do [ "$other" = "$name" ] || rm -f "/etc/sbx/$other"; done',
      "field '.environment[]' > /etc/sbx/env",
      "chown -R sbx:sbx /etc/sbx",
      'printf %s "$mark" > /opt/sbx-release',
      "systemctl restart sbx-serve",
    ].join("\n")
    const applyUnit = ["[Unit]", "Description=sbxctl control plane: what it is to run", "[Service]", "Type=oneshot", "ExecStart=/usr/local/bin/sbx-control-apply"].join("\n")
    const applyTimer = ["[Unit]", "Description=sbxctl control plane: look at what it is to run, every minute", "[Timer]", "OnBootSec=20s", "OnUnitActiveSec=60s", "[Install]", "WantedBy=timers.target"].join("\n")
    // A person on the instance (through Session Manager) runs the same sbx the service does.
    const shell = ["#!/bin/sh", `exec sudo -u sbx env ${environmentOf} AWS_REGION=${region} ${path} $(cat /etc/sbx/env 2>/dev/null) /opt/bun/bin/bun /opt/sbxctl/src/cli.ts "$@"`].join("\n")
    const file = (content: string, to: string, mode = "644") => `echo ${Buffer.from(`${content}\n`).toString("base64")} | base64 -d > ${to} && chmod ${mode} ${to}`
    const userData = [
      "#!/bin/bash",
      "set -euxo pipefail",
      `# sbxctl's control plane ${name}`,
      "export HOME=/root",
      "dnf install -y -q git docker tar gzip unzip xfsprogs jq",
      // Its data disk is made a moment after the instance, and found by name. One that an earlier
      // instance still holds is taken from it: that instance is being put aside.
      'token=$(curl -fsS -X PUT -H "X-aws-ec2-metadata-token-ttl-seconds: 600" http://169.254.169.254/latest/api/token)',
      'meta() { curl -fsS -H "X-aws-ec2-metadata-token: $token" "http://169.254.169.254/latest/meta-data/$1"; }',
      "id=$(meta instance-id)",
      "zone=$(meta placement/availability-zone)",
      `disk() { aws ec2 describe-volumes --region ${region} --filters Name=tag:Name,Values=${name}-data Name=availability-zone,Values=$zone --query "Volumes[0].$1" --output text 2>/dev/null || true; }`,
      'for _ in $(seq 1 120); do volume=$(disk VolumeId); [ -n "$volume" ] && [ "$volume" != None ] && break; sleep 5; done',
      '[ -n "$volume" ] && [ "$volume" != None ] || { echo "the data disk was never made"; exit 1; }',
      'holder=$(disk "Attachments[0].InstanceId")',
      'if [ "$holder" != "$id" ]; then',
      `  if [ -n "$holder" ] && [ "$holder" != None ]; then aws ec2 detach-volume --region ${region} --volume-id "$volume" --force; aws ec2 wait volume-available --region ${region} --volume-ids "$volume"; fi`,
      `  aws ec2 attach-volume --region ${region} --volume-id "$volume" --instance-id "$id" --device ${DISK}`,
      "fi",
      `for _ in $(seq 1 90); do [ -e ${DISK} ] && break; sleep 2; done`,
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
      file(shell, "/usr/local/bin/sbx", "755"),
      file(apply, "/usr/local/bin/sbx-control-apply", "755"),
      file(serve, "/etc/systemd/system/sbx-serve.service"),
      file(applyUnit, "/etc/systemd/system/sbx-control-apply.service"),
      file(applyTimer, "/etc/systemd/system/sbx-control-apply.timer"),
      "systemctl daemon-reload",
      "systemctl enable sbx-serve",
      // From here it keeps itself to what the stack says: now, and every minute after.
      "systemctl enable --now sbx-control-apply.timer",
      "/usr/local/bin/sbx-control-apply || true",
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
    // The instance attaches it itself when it starts (above): a new instance takes it from the
    // one it replaces, which no stack can do in the order stacks do things.
    yield* AWS.EC2.Volume("Disk", { availabilityZone: instance.availabilityZone as unknown as string, size: yield* DISK_GIB, volumeType: "gp3", encrypted: true, tags: { ...tags, Name: `${name}-data` } })

    // ---------------------------------------------------------------- how it is reached

    // The one address inside the VPC that CloudFront reaches, whichever instance is behind it.
    // The instance puts itself there when it starts (the `apply` script above).
    const balancer = yield* AWS.ELBv2.LoadBalancer("Balancer", { name, scheme: "internal", type: "network", subnets: [subnetId], securityGroups: [front.groupId], tags })
    const targets = yield* AWS.ELBv2.TargetGroup("Targets", {
      name,
      vpcId,
      port: PORT,
      protocol: "TCP",
      targetType: "instance",
      healthCheckProtocol: "HTTP",
      healthCheckPath: "/healthz",
      healthCheckInterval: "10 seconds",
      healthyThresholdCount: 2,
      attributes: { "deregistration_delay.timeout_seconds": "30" },
      tags,
    })
    // A connection that says nothing for an hour is still someone's ssh session.
    yield* AWS.ELBv2.Listener("Listener", { loadBalancerArn: balancer.loadBalancerArn, targetGroupArn: targets.targetGroupArn, port: PORT, protocol: "TCP", attributes: { "tcp.idle_timeout.seconds": "3600" } })

    // Its own name: a certificate for it (CloudFront takes one from us-east-1 only), validated
    // in the zone that has the name.
    const domain = (yield* DOMAIN).trim().toLowerCase().replace(/\.$/, "")
    if (domain && !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(domain)) return yield* Effect.die(new Error(`SBX_CONTROL_DOMAIN is a DNS name, not ${JSON.stringify(domain)}`))
    const certificate = domain ? yield* AWS.ACM.Certificate("Certificate", { domainName: domain, validationMethod: "DNS", region: "us-east-1", tags }) : undefined

    const origin = yield* AWS.CloudFront.VpcOrigin("Entrance", { name: `${name}-entrance`, arn: balancer.loadBalancerArn, httpPort: PORT, originProtocolPolicy: "http-only", tags })
    const distribution = yield* AWS.CloudFront.Distribution("Address", {
      comment: `${name}: sbxctl's control plane`,
      origins: [
        {
          id: "sbx",
          domainName: balancer.dnsName,
          // A wake takes minutes and says something every ten seconds: a minute of silence is long.
          vpcOriginConfig: { vpcOriginId: origin.vpcOriginId, originReadTimeout: "60 seconds", originKeepaliveTimeout: "60 seconds" },
        },
      ],
      // Nothing is ever cached, every method is allowed, and everything a client sends reaches
      // the origin, its sign-in too. Said in full: what CloudFront does by itself is GET and
      // HEAD only, without the Authorization header.
      ...(certificate
        ? { aliases: [domain], viewerCertificate: { cloudFrontDefaultCertificate: false, acmCertificateArn: certificate.certificateArn, sslSupportMethod: "sni-only", minimumProtocolVersion: "TLSv1.2_2021" } }
        : {}),
      defaultCacheBehavior: {
        targetOriginId: "sbx",
        viewerProtocolPolicy: "https-only",
        allowedMethods: ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"],
        forwardedValues: { QueryString: true, Cookies: { Forward: "all" }, Headers: { Quantity: 1, Items: ["*"] } },
        minTtl: "0 seconds",
        defaultTtl: "0 seconds",
        maxTtl: "0 seconds",
      },
      tags,
    })

    // The name, pointing at CloudFront: in the zone that has it (found by name, as for the
    // certificate). An alias, and for IPv6 too.
    if (domain) {
      for (const type of ["A", "AAAA"] as const) {
        yield* AWS.Route53.Record(`Name${type}`, { name: domain, type, aliasTarget: { hostedZoneId: distribution.hostedZoneId, dnsName: distribution.domainName } })
      }
    }

    return {
      /** `[profiles.P.control] url`: what a person's machine is given. */
      url: domain ? `https://${domain}` : Output.interpolate`https://${distribution.domainName}`,
      /** CloudFront's own name for it, which keeps working with a name of your own too. */
      cloudfront: Output.interpolate`https://${distribution.domainName}`,
      /** What it is in the account: give it what the profile's provider asks of a person (for the
       * nitro provider, an entry on the cluster: SBX_USERS of infra/nitro). */
      role: role.roleArn,
      /** `aws ssm start-session --target <this>`: a shell on it, where `sbx` is the service's own. */
      instance: instance.instanceId,
    }
  }),
)

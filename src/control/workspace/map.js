import { repoList } from "./repos.js"
import { $, esc, icon, logo, heading, mark } from "./ui.js"

const count = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`
const nodeIcon = (image) => (image.startsWith("aws-") ? logo(image) : `<span class="tile">${icon(image)}</span>`)

// Labels and explanations live here. The stack supplies the services, their
// logical resources and connections. Clients and providers come from the session.
function diagram(ctx, profiles) {
  const s = ctx.stack
  const providers = [...new Set(profiles.flatMap((p) => (p.providers || []).map((item) => item.name)))]
  const nodes = [
    { kind: "clients", resources: [] },
    ...(ctx.issuer ? [{ kind: "identity", parent: "clients", resources: [] }] : []),
    ...(s?.nodes || [{ kind: "host", parent: "clients", resources: [] }]),
    ...(providers.length ? [{ kind: "compute", parent: "host", resources: [] }] : []),
  ]
  const labels = {
    clients: [
      "square-terminal",
      "Clients",
      "Browser & CLI",
      "The dashboard and sbx send authenticated requests to the same HTTPS endpoint.",
    ],
    identity: [
      "fingerprint",
      "Identity",
      "OpenID Connect",
      `People sign in through ${ctx.issuer}. Profile permissions determine what they can do.`,
    ],
    compute: ["boxes", "Sandboxes", count(providers.length, "provider"), `The visible profiles use ${providers.join(", ")} for sandbox compute.`],
    host: s
      ? [
          "aws-ec2",
          "Control plane",
          s.instance,
          `sbx serve runs on Amazon Linux 2023 (${s.architecture}) with Bun ${s.bun}. The instance has no public IP. Operators connect through Session Manager.`,
        ]
      : ["server", "Control plane", "sbx serve", "The control plane checks permissions and runs sandbox commands for the signed-in user."],
  }
  if (s) {
    Object.assign(labels, {
      edge: [
        "aws-cloudfront",
        "CloudFront",
        "HTTPS only",
        `CloudFront forwards requests without caching through a private VPC origin. ${s.domain ? "The custom address is " + s.domain + "." : "The distribution uses its default address."}`,
      ],
      dns: ["aws-route53", "Route 53", "A + AAAA", `IPv4 and IPv6 aliases point ${s.domain} at CloudFront.`],
      certificate: [
        "aws-certificate-manager",
        "Certificate",
        "ACM · us-east-1",
        `AWS Certificate Manager validates ${s.domain} through DNS and provides the TLS certificate for CloudFront.`,
      ],
      balancer: [
        "aws-elb",
        "Load balancer",
        `TCP · ${s.port}`,
        `The internal network load balancer forwards requests to the instance on port ${s.port} and checks /healthz every 10 seconds.`,
      ],
      network: [
        "aws-vpc",
        "Private network",
        s.newVpc ? "New VPC · NAT" : "Existing VPC",
        `${s.newVpc ? "The stack creates a VPC with one availability zone and a NAT gateway." : "The instance uses the supplied VPC and private subnet."} Two security groups restrict inbound traffic to the CloudFront path.`,
      ],
      disk: [
        "hard-drive",
        "Data disk",
        `${s.diskGiB} GiB · gp3`,
        "The encrypted EBS volume keeps Docker images and local state when the instance is replaced.",
      ],
      role: [
        "aws-iam",
        "Instance role",
        s.policies ? `${s.policies} extra ${s.policies === 1 ? "policy" : "policies"}` : "Session Manager",
        "The instance role reads the release, registers the host with the load balancer and attaches its disk. Managed policies grant any additional provider access.",
      ],
      secrets: [
        "aws-secrets-manager",
        "Secrets Manager",
        count(s.secrets, "secret"),
        "The role can read the named secrets. Secret names and values stay off the dashboard.",
      ],
      release: [
        "aws-systems-manager",
        "Parameter Store",
        s.config,
        `The instance checks for updates every minute. It runs sbxctl at ${s.ref} from the ${s.customRepo ? "custom" : "default"} repository with ${count(s.variables, "environment variable")}.`,
      ],
      access: [
        "shield",
        "Network access",
        count(s.groups, "security group"),
        `The control plane can reach TCP ports ${s.ports.join(", ")} on the specified groups. ${s.agentPort ? "The agent gateway uses port " + s.agentPort + "." : "The agent gateway is disabled."}`,
      ],
    })
  }
  const byKind = new Map(nodes.map((n) => [n.kind, n]))
  const path = []
  for (let node = byKind.get("host"); node; node = byKind.get(node.parent)) path.unshift(node)
  return { nodes, path, labels }
}

function inputs(s) {
  return `<div class="stack-inputs" hidden>${s.inputs
    .map(
      ({ label, key, value }) =>
        `<div><span>${esc(label)}<small class="mono">${esc(key)}</small></span><strong>${esc(value)}</strong></div>`,
    )
    .join("")}
    <div class="stack-note">${icon("lock-keyhole")}Private identifiers, secret names and environment values are hidden.</div></div>`
}

export function overview(el, ctx, profiles) {
  const s = ctx.stack
  const host = new URL(ctx.control).host
  const model = diagram(ctx, profiles)
  const { nodes, path, labels } = model
  function button(node, position = "") {
    const [img, name, summary] = labels[node.kind]
    return `<button class="node ${position}" data-kind="${node.kind}" aria-pressed="${node.kind === "host"}">${nodeIcon(img)}<span><strong>${esc(name)}</strong><small>${esc(summary)}</small></span></button>`
  }
  function branch(node) {
    return button(node) + nodes.filter((child) => child.parent === node.kind).map(branch).join("")
  }
  // Each hop has space above and below it. Further dependencies share a
  // branch to the right, or sit beside their parent on narrow screens.
  let columns = path.length
  const lanes = path.map((hop) => {
    const children = nodes.filter((n) => n.parent === hop.kind && !path.includes(n))
    const side = children.filter((n) => hop.kind === "host" && !["disk", "compute"].includes(n.kind))
    if (side.length) columns++
    const adjacent = children.filter((n) => !side.includes(n))
    return `<div class="lane">${button(hop, "hop")}<div class="branches">
      ${adjacent.map((n, i) => button(n, i ? "below" : "above")).join("")}
      ${side.length ? `<div class="side">${side.map(branch).join("")}</div>` : ""}
    </div></div>`
  })
  const resources = nodes.reduce((total, n) => total + n.resources.length, 0)
  el.insertAdjacentHTML(
    "beforeend",
    heading(
      "Infrastructure",
      s
        ? `${s.name} · ${s.region} · ${count(resources, "Alchemy resource")}`
        : "Runtime connections · No deployment description is available.",
      ctx.preview
        ? `<a href="${esc(ctx.control)}/dashboard" class="btn" target="_blank" rel="noreferrer">${icon("external-link")} Open original</a>`
        : "",
    ) +
      `<section class="card architecture${s ? "" : " runtime"}">
    <div class="row spread map-head"><div class="row"><span class="status"></span><strong>${esc(host)}</strong><span class="badge mono">v${esc(ctx.version)}</span></div>
    <div class="row">${s ? `<div class="map-views"><button aria-pressed="true">${icon("workflow")}Diagram</button><button aria-pressed="false">${icon("sliders-horizontal")}Stack inputs</button></div>` : ""}
    <button class="btn" id="expand" aria-label="Expand diagram">${icon("maximize")}</button></div></div>
    <div class="map-scroll"><div id="map" style="--lanes:${columns}">
      <svg id="wires" aria-hidden="true"></svg>${lanes.join("")}
      <div class="map-key"><span></span>Request path <span></span>Service connection</div>
    </div></div>
    <div id="description" aria-live="polite"></div>${s ? inputs(s) : ""}</section>
    <div class="section-head map-profiles"><h2>Profiles <span class="muted">(${profiles.length})</span></h2><a href="#config">Manage configuration →</a></div><div class="grid">${profiles
      .map(
        (p) => `<article class="card profile">
      <a class="row" href="#config/${encodeURIComponent(p.name)}">${icon("box")}<strong>${esc(p.name)}</strong>${icon("chevron-right")}</a>
      <div class="row muted">${mark(p.providers?.[0]?.name)}${esc(p.error || p.provider)} · ${count(p.plugins?.length || 0, "plugin")}</div>${repoList(p.defaultRepo, p.extra)}</article>`,
      )
      .join("")}</div>`,
  )
  return bindMap(model)
}

function bindMap({ nodes, path, labels }) {
  const map = $("map")
  const card = map.closest(".architecture")
  const buttons = new Map([...map.querySelectorAll(".node")].map((b) => [b.dataset.kind, b]))
  let selected = "host"
  function draw() {
    const offset = map.getBoundingClientRect()
    if (!offset.width) return
    function point(kind) {
      const r = buttons.get(kind).getBoundingClientRect()
      return { x: r.left + r.width / 2 - offset.left, y: r.top + r.height / 2 - offset.top, w: r.width / 2, h: r.height / 2 }
    }
    $("wires").innerHTML = nodes
      .filter((n) => n.parent)
      .map((n) => {
        const a = point(n.parent),
          b = point(n.kind)
        const vertical = Math.abs(a.x - b.x) < 1
        const dy = Math.sign(b.y - a.y)
        const x = a.x + (vertical ? 0 : a.w),
          y = a.y + (vertical ? dy * a.h : 0)
        const X = b.x - (vertical ? 0 : b.w),
          Y = b.y - (vertical ? dy * b.h : 0)
        const m = (x + X) / 2,
          r = Math.min(8, (X - x) / 3, Math.abs(Y - y) / 2)
        const d = vertical || !dy ? `L${X},${Y}` : `H${m - r} Q${m},${y} ${m},${y + r * dy} V${Y - r * dy} Q${m},${Y} ${m + r},${Y} H${X}`
        const active = path.includes(n) || (selected !== "host" && [n.parent, n.kind].includes(selected))
        return `<g class="${active ? "path-on" : ""}"><path d="M${x},${y} ${d}"/><circle cx="${x}" cy="${y}" r="2.5"/>
        <path transform="translate(${X} ${Y}) rotate(${vertical ? dy * 90 : 0})" d="M-5,-4 L-1,0 -5,4"/></g>`
      })
      .join("")
  }
  function select(node) {
    buttons.get(selected).setAttribute("aria-pressed", "false")
    selected = node.kind
    buttons.get(selected).setAttribute("aria-pressed", "true")
    const [img, name, , note] = labels[selected]
    $("description").innerHTML = `${nodeIcon(img)}<div><strong>${esc(name)}</strong><div class="subtitle">${esc(note)}</div></div>
      <div class="resource-ids">${node.resources.map((id) => `<span class="badge mono">${esc(id)}</span>`).join("")}</div>`
    draw()
  }
  for (const node of nodes)
    buttons.get(node.kind).onclick = () => {
      select(node)
      if (matchMedia("(max-width:1000px)").matches && !card.classList.contains("expanded")) {
        $("description").scrollIntoView({ block: "nearest" })
      }
    }
  const views = card.querySelectorAll(".map-views button")
  views.forEach((button, i) => {
    button.onclick = () => {
      views.forEach((b) => b.setAttribute("aria-pressed", b === button))
      map.parentElement.hidden = $("description").hidden = i === 1
      card.querySelector(".stack-inputs").hidden = i === 0
      if (i === 0) draw()
    }
  })
  const toggle = () => {
    const expanded = card.classList.toggle("expanded")
    $("expand").innerHTML = icon(expanded ? "minimize" : "maximize")
    $("expand").setAttribute("aria-label", expanded ? "Collapse diagram" : "Expand diagram")
  }
  $("expand").onclick = toggle
  const escape = (e) => {
    if (e.key === "Escape" && card.classList.contains("expanded")) toggle()
  }
  document.addEventListener("keydown", escape)
  const resize = new ResizeObserver(draw)
  resize.observe(map)
  for (const button of buttons.values()) resize.observe(button)
  select(path.at(-1))
  return () => {
    resize.disconnect()
    document.removeEventListener("keydown", escape)
  }
}

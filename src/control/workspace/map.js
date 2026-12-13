import { repoList } from "./repos.js"
import { $, esc, icon, logo, heading, mark } from "./ui.js"

// The connections describe the reference stack, not an inventory of cloud resources.
const nodes = [
  [
    "user",
    10,
    200,
    "square-terminal",
    "Clients",
    "Browser & CLI",
    "People use the dashboard or sbx. Both reach the same control plane over HTTPS.",
  ],
  [
    "auth",
    10,
    68,
    "fingerprint",
    "Identity",
    "OpenID Connect",
    "The issuer signs people in. Each profile decides who can use it and which people are admins.",
  ],
  [
    "cdn",
    30,
    200,
    "aws-cloudfront",
    "CloudFront",
    "HTTPS edge",
    "CloudFront terminates HTTPS and forwards API and gateway requests through a VPC origin.",
  ],
  [
    "nlb",
    50,
    200,
    "aws-elb",
    "Load balancer",
    "Private NLB",
    "A network load balancer gives the distribution a stable origin when the instance changes.",
  ],
  [
    "release",
    70,
    68,
    "aws-systems-manager",
    "Parameter Store",
    "Release & config",
    "The host checks the release parameter for the version of sbxctl and its configuration.",
  ],
  [
    "host",
    70,
    200,
    "aws-ec2",
    "Control plane",
    "EC2 · sbx serve",
    "The service checks permissions, runs commands and connects clients to sandboxes. Its instance role grants access to AWS services.",
  ],
  [
    "compute",
    70,
    332,
    "boxes",
    "Sandboxes",
    "Provider compute",
    "The selected provider creates isolated environments and handles sleep, wake and removal. Profiles can offer multiple providers.",
  ],
  [
    "secrets",
    90,
    50,
    "aws-secrets-manager",
    "Secrets Manager",
    "Credentials",
    "The control plane reads named credentials through the configured secrets provider. This diagram never reads secret values.",
  ],
  [
    "state",
    90,
    150,
    "aws-dynamodb",
    "DynamoDB",
    "Shared state",
    "A shared registry tracks sandboxes. The default state store also holds profiles and members added on the control plane.",
  ],
  [
    "db",
    90,
    250,
    "aws-rds",
    "RDS",
    "Session index",
    "Optional PostgreSQL storage for full-text session search. A SQL store can also use local SQLite.",
  ],
  [
    "bucket",
    90,
    350,
    "aws-s3",
    "S3",
    "Knowledge store",
    "A knowledge bucket can store session archives and project knowledge separately from the search index.",
  ],
]
const edges = [
  ["user", "auth"],
  ["user", "cdn"],
  ["cdn", "nlb"],
  ["nlb", "host"],
  ["host", "release"],
  ["host", "compute"],
  ...["secrets", "state", "db", "bucket"].map((id) => ["host", id]),
]
const nodeIcon = (image) => (image.startsWith("aws-") ? logo(image) : `<span class="tile">${icon(image)}</span>`)

export function overview(ctx, profiles) {
  const host = new URL(ctx.control).host
  return (
    heading(
      "Infrastructure",
      "AWS reference architecture · Select a service to inspect its role.",
      ctx.preview
        ? `<a href="${esc(ctx.control)}/dashboard" class="btn" target="_blank" rel="noreferrer">${icon("external-link")} Open original</a>`
        : "",
    ) +
    `<section class="card architecture">
    <div class="row spread map-head"><div class="row"><span class="status"></span><strong>${esc(host)}</strong><span class="badge mono">v${esc(ctx.version)}</span></div>
    <div class="row"><span class="muted tight">${profiles.length} profiles</span><button class="btn" id="expand" aria-label="Expand diagram">${icon("maximize")}</button></div></div>
    <div class="map-scroll"><div id="map"><div class="zone">Private network</div>
      <svg id="wires" aria-hidden="true"></svg>
      ${nodes.map(([id, x, y, img, name, desc]) => `<button class="node" aria-pressed="${id === "host"}" id="node-${id}" style="left:${x}%;top:${y}px">${nodeIcon(img)}<span><strong>${name}</strong><small>${desc}</small>${id === "auth" ? `<small class="issuer">${esc(ctx.issuer)}</small>` : ""}</span></button>`).join("")}
      <div class="map-key"><span></span>Request path <span></span>Service connection</div>
    </div></div>
    <div id="description" aria-live="polite"></div></section>
    <div class="section-head"><h2>Profiles</h2><a href="#config">Manage configuration →</a></div><div class="grid">${profiles
      .map(
        (p) => `<article class="card profile">
      <a class="row" href="#config/${encodeURIComponent(p.name)}">${icon("box")}<strong>${esc(p.name)}</strong>${icon("chevron-right")}</a>
      <div class="row muted">${mark(p.providers?.[0]?.name)}${esc(p.error || p.provider)} · ${p.plugins?.length || 0} plugins</div>${repoList(p.defaultRepo, p.extra)}</article>`,
      )
      .join("")}</div>`
  )
}

export function bindMap() {
  const map = $("map")
  let selected = "host"
  function draw() {
    const offset = map.getBoundingClientRect()
    function point(id) {
      const r = $("node-" + id).getBoundingClientRect()
      return { x: r.left + r.width / 2 - offset.left, y: r.top + r.height / 2 - offset.top, w: r.width / 2, h: r.height / 2 }
    }
    $("wires").innerHTML = edges
      .map(([from, to]) => {
        const a = point(from),
          b = point(to)
        if (matchMedia("(max-width:760px)").matches) {
          const primary = ["cdn", "nlb", "host"].includes(to)
          const direction = Math.sign(b.x - a.x)
          let line
          if (b.y === a.y) line = `M${a.x + direction * a.w} ${a.y}H${b.x - direction * b.w}`
          else if (from !== "host") line = `M${a.x} ${a.y + a.h}V${b.y - b.h}`
          else {
            const mid = offset.width / 2
            const side = Math.sign(b.x - mid)
            line = `M${a.x} ${a.y + a.h}v9H${mid}V${b.y}H${b.x - side * b.w}`
          }
          return `<path class="${primary || (selected !== "host" && [from, to].includes(selected)) ? "path-on" : ""}" d="${line}"/>`
        }
        const vertical = a.x === b.x
        const dy = Math.sign(b.y - a.y)
        const x = a.x + (vertical ? 0 : a.w),
          y = a.y + (vertical ? dy * a.h : 0)
        const X = b.x - (vertical ? 0 : b.w),
          Y = b.y - (vertical ? dy * b.h : 0)
        const m = (x + X) / 2,
          r = Math.min(10, (X - x) / 3)
        const d = vertical || !dy ? `L${X},${Y}` : `H${m - r} Q${m},${y} ${m},${y + r * dy} V${Y - r * dy} Q${m},${Y} ${m + r},${Y} H${X}`
        const primary = ["cdn", "nlb", "host"].includes(to)
        return `<g class="${primary || (selected !== "host" && [from, to].includes(selected)) ? "path-on" : ""}">
        <path d="M${x},${y} ${d}"/><circle cx="${x}" cy="${y}" r="3"/>
        <path transform="translate(${X} ${Y}) rotate(${vertical ? dy * 90 : 0})" d="M-5,-4 L-1,0 -5,4"/></g>`
      })
      .join("")
  }
  function select(id) {
    $("node-" + selected).setAttribute("aria-pressed", "false")
    selected = id
    $("node-" + selected).setAttribute("aria-pressed", "true")
    const [, , , img, name, , note] = nodes.find((n) => n[0] === selected)
    $("description").innerHTML = `${nodeIcon(img)}<div><strong>${name}</strong><div class="subtitle">${note}</div></div>`
    draw()
  }
  for (const [id] of nodes) $("node-" + id).onclick = () => select(id)
  const toggle = () => {
    const expanded = map.closest(".architecture").classList.toggle("expanded")
    $("expand").innerHTML = icon(expanded ? "minimize" : "maximize")
    $("expand").setAttribute("aria-label", expanded ? "Collapse diagram" : "Expand diagram")
  }
  $("expand").onclick = toggle
  const escape = (e) => {
    if (e.key === "Escape" && map.closest(".expanded")) toggle()
  }
  document.addEventListener("keydown", escape)
  const resize = new ResizeObserver(draw)
  resize.observe(map)
  select(selected)
  return () => {
    resize.disconnect()
    document.removeEventListener("keydown", escape)
  }
}

import { $, api, avatar, skeleton, empty, errorBox, esc, github, heading, icon, slug, toast } from "./ui.js"
import { overview, bindMap } from "./map.js"
import { configuration } from "./settings.js"
import { team } from "./team.js"

export { github }

const pages = [
  ["monitor", "activity", "Sandboxes"],
  ["overview", "workflow", "Infrastructure"],
  ["config", "sliders-horizontal", "Configuration"],
  ["repos", "book-marked", "Repositories"],
  ["team", "users", "Team"],
]

function repositories(el, profiles, sandboxes, warnings) {
  const repos = new Map()
  function add(input, profile, box, role) {
    if (!input) return
    const name = slug(input) || input
    const key = name.toLowerCase()
    if (!repos.has(key)) repos.set(key, { name, profiles: new Map(), boxes: [], branches: new Set() })
    const repo = repos.get(key)
    if (profile) repo.profiles.set(profile, role)
    if (box) {
      repo.boxes.push(box)
      if (box.branch) repo.branches.add(box.branch)
    }
  }
  for (const p of profiles) {
    add(p.defaultRepo, p.name, null, "Primary")
    for (const repo of p.extra) add(repo, p.name, null, "Additional")
  }
  sandboxes.forEach((box) => add(box.repo, null, box))
  el.innerHTML =
    heading(
      "Repositories",
      `${repos.size} repositories across profiles and sandbox inventory`,
      '<input class="input" id="find" type="search" aria-label="Find repository" placeholder="Find repository or branch…">',
    ) +
    warnings.map(errorBox).join("") +
    '<section id="repos" class="grid"></section>'
  function render() {
    const q = $("find").value.trim().toLowerCase()
    $("repos").innerHTML =
      [...repos.values()]
        .sort((a, b) => b.boxes.length - a.boxes.length || a.name.localeCompare(b.name))
        .filter((r) => [r.name, ...r.profiles.keys(), ...r.branches].join(" ").toLowerCase().includes(q))
        .map(
          (r) => `<article class="card profile">${github(r.name)}
        <div class="row muted">${icon("box")}${r.boxes.length} sandboxes · ${r.boxes.filter((b) => b.active).length} active</div>
        <div class="row">${[...r.profiles].map(([p, role]) => `<a class="badge" href="#config/${encodeURIComponent(p)}">${esc(p)} · ${role}</a>`).join("") || '<span class="muted">Inventory only</span>'}</div>
        ${r.branches.size ? `<details><summary>${r.branches.size} branches</summary>${[...r.branches].map((b) => `<div class="mono">${esc(b)}</div>`).join("")}</details>` : ""}
      </article>`,
        )
        .join("") || empty("No matching repositories.")
  }
  $("find").oninput = render
  render()
}

export function start({ ctx, loadAll, state }) {
  document.addEventListener(
    "load",
    (e) => {
      if (e.target.matches?.(".avatar img")) e.target.hidden = false
    },
    true,
  )
  const monitor = document.querySelector(".wrap")
  const root = document.createElement("main")
  root.className = "wrap"
  monitor.before(root)
  root.insertAdjacentHTML(
    "beforebegin",
    `<header class="mast"><div class="shell">
    <div class="row spread brand-line"><div class="row"><a href="#monitor" class="brand">${icon("box")}sbx</a><span class="slash">/</span><strong>Control plane</strong><span class="dev">Dev preview</span></div>
    <div class="row" id="account"><button id="theme" class="btn btn-ghost" aria-label="Toggle theme">${icon("sun-moon")}</button>
    <a id="my-settings" class="identity" href="#config//mine" title="My overrides" aria-label="My overrides for ${esc(ctx.email || ctx.person)}">${avatar(ctx.person || ctx.email, ctx.picture)}<span class="muted">${esc(ctx.email || ctx.person)}</span></a><button id="logout" class="btn">Sign out</button></div></div>
    <nav>${pages.map(([key, img, name]) => `<a href="#${key}">${icon(img)}${name}</a>`).join("")}</nav>
    </div></header><dialog id="dialog"></dialog><div id="toast" role="status" hidden></div>`,
  )
  document.title = "Control plane · sbx"
  $("theme").onclick = () => $("theme-btn").click()
  if ($("logout"))
    $("logout").onclick = async () => {
      try {
        await api("/sign-out", "POST")
        location.reload()
      } catch (e) {
        toast(e.message)
      }
    }
  for (const id of ["user-chip", "theme-btn", "signout-link"]) $(id).classList.add("hidden")
  setTimeout(() => location.reload(), Math.max(0, ctx.expires - Date.now()))
  window.addEventListener("pageshow", (e) => {
    if (e.persisted) location.reload()
  })
  let cleanup,
    version = 0
  async function route() {
    const current = ++version
    window.scrollTo(0, 0)
    cleanup?.()
    cleanup = null
    const [tab, name, view] = location.hash.slice(1).split("/")
    const page = pages.some(([key]) => key === tab) ? tab : "monitor"
    document.querySelectorAll("nav a").forEach((a) => a.setAttribute("aria-current", a.hash === "#" + page ? "page" : "false"))
    monitor.hidden = true
    root.hidden = false
    const el = document.createElement("div")
    root.replaceChildren(el)
    if (page === "monitor") {
      monitor.hidden = false
      root.hidden = true
      if (!state.rawSandboxes && !$("refresh-btn").disabled) loadAll()
      return
    }
    el.innerHTML = skeleton(page)
    try {
      if (page === "team") return await team(el, ctx, route)
      if (page === "config") {
        const listing = await api("/v1/profiles")
        if (current === version) await configuration(el, listing, name, route, ctx, view)
        return
      }
      const warnings = []
      const optional = async (path) => {
        try {
          return await api(path)
        } catch (err) {
          warnings.push(err)
          return {}
        }
      }
      const [listing, repos, inventory] = await Promise.all([
        api("/v1/profiles"),
        optional("/repositories"),
        page === "repos" ? optional("/v1/dashboard/sandboxes") : null,
      ])
      if (current !== version) return
      const profiles = listing.profiles.map((p) => ({
        ...p,
        defaultRepo: repos[p.name]?.primary ?? p.defaultRepo,
        extra: repos[p.name]?.extra ?? [],
      }))
      if (page === "repos") return repositories(el, profiles, inventory.sandboxes || [], warnings)
      el.innerHTML = warnings.map(errorBox).join("") + overview(ctx, profiles)
      cleanup = bindMap()
    } catch (err) {
      el.innerHTML = errorBox(err) + '<button class="btn">Retry</button>'
      el.querySelector("button").onclick = route
    }
  }
  $("my-settings").onclick = (event) => {
    if (location.hash === event.currentTarget.hash) {
      event.preventDefault()
      route()
    }
  }
  window.addEventListener("hashchange", route)
  route()
}

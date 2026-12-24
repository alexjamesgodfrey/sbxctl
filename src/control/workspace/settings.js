import { repoFields, bindRepos, extraRepos, checkRepos, repoList } from "./repos.js"
import { $, api, date, dialog, empty, errorBox, esc, github, heading, icon, mark, markInfo, skeleton, avatar, title, toast } from "./ui.js"

const groups = [
  ["Runtime", ["sandbox", "tags", "", "sleep", "schedule", "start", "image", "cache", "preview", "repo"]],
  ["Providers", ["modal", "nitro", "exe", "aws", "secrets", "state", "cron", "control"]],
  ["Development", ["github", "git", "editor", "t3", "ssh", "welcome", "coauthors", "rex"]],
  ["Agents", ["claude", "codex", "codex_app", "opencode", "models", "antigravity", "mcp", "browse"]],
  ["Network & access", ["auth", "gateway", "edge", "egress", "tailscale", "extra_tailnet"]],
  ["Data & services", ["knowledge", "sessions", "s3", "board", "telemetry", "webhooks"]],
]
const label = (name) => markInfo(name)?.name ?? title(name)
const display = (value) => (value === "" ? "Empty" : typeof value === "string" ? value : JSON.stringify(value, null, 2))
const base = "/v1/profiles"
const options = (names) => names.map((name) => `<option>${esc(name)}</option>`).join("")
const sections = (data) => data.sections.flatMap((section) => section.entries.map((entry) => ({ ...entry, section: section.name })))

function create(names) {
  const form = dialog(
    "Create profile",
    `<label>Profile name<input class="input" name="name" pattern="[a-z][a-z0-9\\-]{0,62}" required placeholder="web"></label>
    <label>Start from<select class="select" name="like"><option value="">Team defaults</option>${options(names)}</select></label>
    <label>Provider<select class="select" name="provider"><option value="">Inherit</option>${options(["modal", "nitro", "exe"])}</select></label>
    <label>Primary repository (optional)<input class="input" name="repo" placeholder="owner/repo"></label>
    ${repoFields([])}
    <p class="callout warn">Creates a shared profile on the live control plane.</p>`,
    "Create profile",
    async (data) => {
      const input = Object.fromEntries([...data].filter(([k, value]) => k !== "extra" && value.trim()))
      if (input.repo) input.repo = input.repo.trim()
      const extra = extraRepos(data)
      checkRepos(input.repo, extra)
      if (extra.length) input.settings = { sandbox: { repos: extra } }
      await api(base, "POST", input)
      toast("Profile created")
      location.hash = "config/" + input.name
    },
  )
  bindRepos(form)
}

function edit(entry, data, refresh) {
  const { setting, value, from, scope } = entry
  const isObject = typeof value === "object"
  const multi = setting === "sandbox.repos"
  const control = multi
    ? repoFields(value)
    : typeof value === "boolean"
      ? `<select name="value" class="select">${options([value, !value])}</select>`
      : isObject || String(value).includes("\n")
        ? `<textarea class="input mono" name="value">${esc(display(value))}</textarea>`
        : `<input name="value" class="input" value="${esc(value)}" ${typeof value === "number" ? 'type="number" required step="any"' : ""}>`
  const team = data.admin && scope === "yours"
  const form = dialog(
    `Edit ${data.profile}`,
    `<div><b class="mono">${esc(setting)}</b><p class="muted">${esc(entry.about)}</p></div>
    ${team ? '<label>Apply to<select class="select" name="scope"><option value="personal">Only me</option><option value="team">Everyone using this profile</option></select></label>' : ""}
    <label>Action<select class="select" name="action"><option value="set">Set value</option><option value="unset">Unset and inherit</option></select></label>
    ${multi ? `<div id="new-value">${control}</div>` : `<label id="new-value">Value${isObject ? " (JSON)" : ""}${control}</label>`}
    <p class="muted">Current source · ${esc(from)}</p>
    <p id="scope-note" class="callout warn"></p>`,
    "Apply change",
    async (input) => {
      const unset = input.get("action") === "unset"
      const raw = input.get("value")
      let next = raw
      if (multi) next = extraRepos(input)
      else if (!unset && typeof value !== "string") {
        try {
          next = JSON.parse(raw)
        } catch {
          throw Error("Enter valid JSON for this setting.")
        }
        if (next === null || typeof next !== typeof value || Array.isArray(next) !== Array.isArray(value))
          throw Error("Keep the original value type.")
      }
      const path = base + "/" + data.profile
      const all = sections(await api(path))
      const latest = all.find((e) => e.setting === setting)
      if (!unset && (multi || setting === "sandbox.repo")) {
        const get = (key) => all.find((e) => e.setting === key)?.value
        if (!multi) next = next.trim()
        checkRepos(multi ? get("sandbox.repo") : next, multi ? next : get("sandbox.repos") || [])
      }
      if (!latest || latest.from !== from || JSON.stringify(latest.value) !== JSON.stringify(value) || latest.scope !== scope)
        throw Error("This setting has changed. Reload to review it before saving.")
      const result = await api(path, "PATCH", {
        team: input.get("scope") === "team",
        ...(unset ? { unset: [setting] } : { set: { [setting]: next } }),
      })
      toast(result.changes?.[0]?.changed === false ? "No change was needed" : `${setting} ${unset ? "unset" : "saved"}`)
      refresh()
    },
  )
  if (multi) bindRepos(form)
  form.onchange = () => {
    const everyone = scope !== "yours" || new FormData(form).get("scope") === "team"
    $("scope-note").textContent = everyone
      ? "This changes the live profile for everyone. Personal overrides may still apply."
      : "This changes only your settings on the live control plane."
    $("new-value").hidden = form.elements.namedItem("action").value === "unset"
    for (const input of $("new-value").querySelectorAll("input, select, textarea")) input.disabled = $("new-value").hidden
  }
  form.onchange()
}

function addTag(data, refresh) {
  dialog(
    `Add tag to ${data.profile}`,
    `<label>Tag name<input class="input" name="key" required maxlength="64" placeholder="team"></label>
    <label>Tag value<input class="input" name="value" maxlength="256" placeholder="platform"></label>
    <p class="callout warn">Applies to new sandboxes of ${esc(data.profile)} and appears on the dashboard. Leave value empty to clear an inherited default.</p>`,
    "Add tag",
    async (input) => {
      const key = String(input.get("key") ?? "").trim()
      const val = String(input.get("value") ?? "")
      if (!key) throw Error("Enter a tag name.")
      if (/[\s=]/.test(key) || /\p{Cc}/u.test(key)) throw Error('Tag names cannot contain spaces, "=", or control characters.')
      if (key.length > 64) throw Error("Tag names can be 64 characters at most.")
      if (["sbx.parent", "sbx.root", "sbx.depth"].includes(key)) throw Error(`Tag "${key}" is reserved by sbx.`)
      if (/\p{Cc}/u.test(val)) throw Error("Tag values must be one line of text.")
      if (val.length > 256) throw Error("Tag values can be 256 characters at most.")
      const result = await api(base + "/" + data.profile, "PATCH", { set: { ["tags." + key]: val } })
      toast(result.changes?.[0]?.changed === false ? "No change was needed" : `tags.${key} saved`)
      refresh()
    },
  )
}

async function history(el, path) {
  el.innerHTML = skeleton("history")
  try {
    const { changes } = await api(path + "/history")
    el.innerHTML =
      changes
        .map(
          (
            c,
          ) => `<details class="change"><summary><strong>${esc(c.setting)}</strong> · ${esc(c.person)} <span class="muted">${esc(date(c.at))}</span></summary>
      <div class="pair">${[c.before, c.after].map((v, i) => `<div><small>${i ? "After" : "Before"}</small><pre class="json">${esc(v === null ? "Unset" : display(v))}</pre></div>`).join("")}</div></details>`,
        )
        .join("") || empty("No shared changes recorded.")
  } catch (err) {
    el.innerHTML = errorBox(err)
  }
}

function quickSettings(entries) {
  const panels = [
    [
      "Compute",
      "cpu",
      [
        ["sandbox.cpu", "CPU", " vCPU"],
        ["sandbox.memory", "Memory", " MiB"],
        ["sandbox.region", "Region"],
        ["sandbox.runtime", "Runtime"],
      ],
    ],
    [
      "Lifecycle",
      "timer",
      [
        ["sleep.enabled", "Auto sleep"],
        ["sleep.idle_minutes", "Idle time", " min"],
        ["sandbox.timeout_hours", "Lifetime", " h"],
        ["sandbox.keep_snapshots", "Snapshots"],
      ],
    ],
    [
      "Workspace",
      "square-terminal",
      [
        ["sandbox.t3_version", "T3 version"],
        ["sandbox.docker", "Docker"],
        ["sandbox.repo_setup", "Repo setup"],
        ["sandbox.fresh", "Fresh wake"],
      ],
    ],
    [
      "Connections",
      "network",
      [
        ["gateway.enabled", "Gateway"],
        ["ssh.enabled", "SSH"],
        ["github.enabled", "GitHub"],
        ["tailscale.enabled", "Tailscale"],
      ],
    ],
  ]
  return `<div class="quick">${panels
    .map(
      ([name, img, fields]) => `<section class="card">
    <h3 class="row">${icon(img)}${name}</h3>
    ${fields
      .map(([key, caption, unit]) => {
        const e = entries.find((x) => x.setting === key)
        if (!e) return ""
        const editable = e.changeable && e.scope
        const inheritedIdle = key === "sleep.idle_minutes" && e.value === 0
        const value = inheritedIdle
          ? `<b>${esc(entries.find((x) => x.setting === "sandbox.idle_minutes")?.value ?? 30)} min · inherited</b>`
          : typeof e.value === "boolean"
            ? `<span class="badge ${e.value ? "active" : ""}">${e.value ? "On" : "Off"}</span>`
            : `<b>${esc(e.value === "" ? "Provider default" : e.value)}${unit || ""}</b>`
        return `<button class="row" title="${esc(e.about)}" ${editable ? `data-index="${entries.indexOf(e)}"` : "disabled"}><span>${caption}</span>${value}${icon(editable ? "pencil" : "lock-keyhole")}</button>`
      })
      .join("")}</section>`,
    )
    .join("")}</div>`
}

export async function configuration(el, listing, name, reload, ctx, view) {
  const names = listing.profiles.map((p) => p.name)
  let section = null,
    search = "",
    filter = ["mine", "personal"].includes(view) ? view : ""
  const profile = names.includes(name) ? name : listing.defaultProfile || names[0]
  const path = base + "/" + profile
  $("my-settings").href = "#config/" + (profile || "") + "/mine"
  el.innerHTML = heading(
    "Configuration",
    "Profile settings, inherited defaults and shared change history.",
    `<select class="select" aria-label="Profile" id="profiles">${options(names)}</select><button class="btn" id="new">${icon("plus")} New profile</button>`,
  )
  $("new").onclick = () => create(names)
  if (!profile) return
  $("profiles").value = profile
  const profileHash = (selected) => "#config/" + selected + (["mine", "personal"].includes(filter) ? "/" + filter : "")
  $("profiles").onchange = (e) => {
    location.hash = profileHash(e.target.value)
  }
  const content = document.createElement("section")
  el.append(content)
  const info = listing.profiles.find((p) => p.name === profile)
  async function load() {
    content.innerHTML = skeleton("settings")
    const data = await api(path)
    if (!el.isConnected) return
    const entries = sections(data)
    const value = (key) => entries.find((e) => e.setting === key)?.value
    const made = data.source?.match(/\(made on its control plane by (.+)\)$/)?.[1]
    const tagsLocked = (data.locked ?? []).some((p) => p === "*" || p === "tags.*")
    const canAddTag = Boolean(data.admin) || (Boolean(made) && !tagsLocked && entries.some((e) => e.scope === "profile"))
    const other = data.sections.map((s) => s.name).filter((s) => !groups.some((g) => g[1].includes(s)))
    const categories = other.length ? [...groups, ["Other", other]] : groups
    const repo = value("sandbox.repo")
    const extra = value("sandbox.repos") || []
    const personal = entries.filter((e) => e.from === "yours")
    const allowed = entries.filter((e) => e.scope === "yours")
    const editRepo = (key, label) => {
      const entry = entries.find((e) => e.setting === key)
      return entry?.changeable && entry.scope
        ? `<button class="btn" data-index="${entries.indexOf(entry)}">${icon("pencil")}${label}</button>`
        : ""
    }
    const plugins = info?.plugins ?? []
    const agents = plugins.filter((id) => markInfo(id)?.agent)
    const tools = plugins.filter((id) => !markInfo(id)?.agent)
    const tooltip = (id) => {
      const details = (markInfo(id)?.fields ?? []).flatMap((key) => {
        const v = value(key)
        return v !== "" && ["string", "number", "boolean"].includes(typeof v) ? [key + " = " + v] : []
      })
      return esc([markInfo(id)?.name ?? id, ...details].join("\n"))
    }
    const stack = [agents, tools].filter((group) => group.length).map((group) =>
      `<span class="plugin-stack">${group.map((id) => `<span title="${tooltip(id)}" aria-label="${esc(label(id))}">${mark(id)}</span>`).join("")}</span>`
    ).join('<span class="plugin-divider"></span>')
    const profileMark = value("provider") || info?.providers?.[0]?.name
    content.innerHTML = `<div class="card summary">
      <div class="row spread"><div class="row">${icon("box")}<h2>${esc(profile)}</h2>
      ${profile === listing.defaultProfile ? '<span class="badge">Default</span>' : ""}
      ${info?.access ? `<span class="badge${info.open ? "" : " warn"}" title="access.people">Open to ${esc(info.access.join(", "))}${info.open ? "" : ", not to you"}</span>` : ""}
      <span class="muted">${made ? "Created by " + esc(made) : "Config file"}</span></div>
      <div class="row"><button class="btn" id="changes">${icon("history")} History</button>
      ${made && (data.admin || entries.some((e) => e.scope === "profile")) ? `<button class="btn" id="rename">Rename</button><button class="btn btn-ghost" id="delete">${icon("trash-2")} Remove</button>` : ""}</div></div>
      <div class="specs">${[
        ["Provider", `<span class="row">${mark(profileMark)}${esc(profileMark || info?.provider)}</span>`],
        ["CPU", esc(value("sandbox.cpu")) + " vCPU"],
        ["Memory", esc(value("sandbox.memory")) + " MiB"],
        ["Plugins", `<span class="row">${stack || "0"}</span>`],
        ["Repositories", repoList(repo, extra)],
      ]
        .map(([k, v]) => `<div><small>${k}</small><div>${v}</div></div>`)
        .join("")}</div>
      <div class="row spread extras"><button class="my-settings btn" id="my-overrides">${avatar(ctx.person || ctx.email, ctx.picture)} My overrides <b>${personal.length}</b></button>
      <div class="row">${editRepo("sandbox.repo", "Primary repo")}${editRepo("sandbox.repos", "Additional repos")}</div></div>
      <details class="details"><summary>Profile details</summary>
        <dl class="kv">${[
          ["Providers", info.providers?.map((p) => p.description).join(", ")],
          ["State", info.state],
          ["Secret store", value("secrets.provider")],
          ["Gateway", value("gateway.domain")],
          ["Source", data.source],
          ["Locks", data.locked?.join(", ")],
        ]
          .filter(([, v]) => v)
          .map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`)
          .join("")}
          ${plugins.length ? `<dt>Plugins</dt><dd class="plugin-list">${plugins.map((id) =>
            `<span class="row" title="${tooltip(id)}">${mark(id)}${esc(markInfo(id)?.name ?? id)}</span>`).join("")}</dd>` : ""}</dl>
      </details></div>

      <div class="row spread tools"><input class="input" id="find" type="search" placeholder="Search all ${entries.length} settings…" aria-label="Search all settings">
        <select id="filter" class="select" aria-label="Filter settings"><option value="">All settings</option><option value="mine">My overrides</option><option value="personal">Can personalize</option><option value="custom">Configured</option><option value="edit">Editable</option><option value="locked">Locked</option></select></div>
      <div class="layout"><aside id="groups"></aside><section id="settings" class="card"></section></div>`
    $("my-overrides").onclick = () => {
      filter = $("filter").value = filter === "mine" ? "" : "mine"
      search = $("find").value = ""
      render()
    }
    $("find").value = search
    $("filter").value = filter
    $("find").oninput = (e) => {
      search = e.target.value
      render()
    }
    $("filter").onchange = (e) => {
      filter = e.target.value
      render()
    }
    $("changes").onclick = () => {
      dialog(profile + " · Shared history", '<div id="log"></div>')
      history($("log"), path)
    }
    if ($("rename"))
      $("rename").onclick = () =>
        dialog(
          "Rename profile",
          `<label>New name<input class="input" required pattern="[a-z][a-z0-9\\-]{0,62}" name="name" value="${esc(profile)}"></label>
        <p class="callout warn">Renames ${esc(profile)} for everyone. The profile must have no sandboxes. Update references in scripts and local configuration.</p>`,
          "Rename profile",
          async (input) => {
            const name = input.get("name")
            await api(path + "/rename", "POST", { name })
            toast("Profile renamed")
            location.hash = "config/" + name
          },
        )
    if ($("delete"))
      $("delete").onclick = () =>
        dialog(
          "Remove profile",
          `<p>Remove ${esc(profile)} for everyone on this control plane? Profiles with sandboxes cannot be removed.</p><label>Type the profile name to confirm<input class="input" required name="name"></label>`,
          "Remove profile",
          async (input) => {
            if (input.get("name") !== profile) throw Error("Enter the exact profile name.")
            await api(path, "DELETE")
            toast("Profile removed")
            if (location.hash === "#config") reload()
            else location.hash = "config"
          },
          true,
        )
    function render() {
      if (location.hash !== profileHash(profile)) window.history.replaceState(null, "", profileHash(profile))
      const q = search.trim().toLowerCase()
      const mine = filter === "mine"
      $("my-overrides").setAttribute("aria-pressed", String(mine))
      const match = {
        mine: (e) => e.from === "yours",
        personal: (e) => e.scope === "yours",
        custom: (e) => e.from !== "default",
        edit: (e) => e.changeable && e.scope,
        locked: (e) => e.locked,
      }[filter]
      const all = entries.filter(
        (e) => (!q || [e.setting, e.about, e.from, display(e.value)].join(" ").toLowerCase().includes(q)) && (!match || match(e)),
      )
      const shown = q || filter ? all : all.filter((e) => e.section === section)
      const overview = section === null && !q && !filter
      $("settings").classList.toggle("card", !overview)
      $("groups").innerHTML =
        `<button data-overview aria-pressed="${overview}">${icon("layout-dashboard")} Overview</button>` +
        categories
          .map(([group, names]) => {
            const items = names
              .map((n) => {
                const count = all.filter((e) => e.section === n).length
                if (!count && (n !== "tags" || q || filter)) return ""
                return `<button data-section="${esc(n)}" aria-pressed="${!q && !filter && n === section}">${mark(n)}${esc(label(n))}<small>${count}</small></button>`
              })
              .join("")
            return items ? `<div><h3>${group}</h3>${items}</div>` : ""
          })
          .join("")
      if (overview) {
        $("settings").innerHTML =
          (data.ignored?.length ? `<div class="callout warn">Ignored personal settings · ${esc(data.ignored.join(", "))}</div>` : "") +
          quickSettings(entries)
        return
      }
      const ignored = data.ignored?.length
        ? `<div class="callout warn">Ignored personal settings · ${esc(data.ignored.join(", "))}</div>`
        : ""
      const intro =
        mine || filter === "personal"
          ? `<div class="row spread inset override-head"><div class="row">${avatar(ctx.person || ctx.email, ctx.picture)}
        <div><h2>${mine ? "My overrides" : "Personal settings"} · ${shown.length}</h2>
        <small>${esc(ctx.email || ctx.person)} · ${esc(profile)}</small></div></div>
        <button class="btn" data-switch>${mine ? "Can personalize · " + allowed.length : "My overrides · " + personal.length}</button></div>
        ${ignored}`
          : !q && !filter && section === "tags"
            ? `<div class="row spread inset"><div><h2>${esc(label(section))}</h2><small>Default tags applied to new sandboxes and shown on the dashboard. Per-sandbox tags override.</small></div><div class="row"><small>${shown.length} ${shown.length === 1 ? "tag" : "tags"}</small>${canAddTag ? `<button class="btn" id="add-tag">${icon("plus")} Add tag</button>` : ""}</div></div>`
            : `<div class="row spread inset"><h2>${q || filter ? "Results" : esc(label(section))}</h2><small>${shown.length} settings</small></div>`
      $("settings").innerHTML =
        intro +
        (shown
          .map((e) => {
            const editable = e.changeable && e.scope
            const v = e.value
            const keyTitle = e.section === "tags" ? esc(e.key) : esc(title(e.key).replace(/\b(Cpu|Gpu|T3|Ssh|Url|Api)\b/gi, (word) => word.toUpperCase()))
            const field =
              typeof v === "boolean"
                ? `<span class="badge ${v ? "active" : ""}">${v ? "Enabled" : "Disabled"}</span>`
                : e.setting === "sandbox.repos"
                  ? repoList("", v)
                  : e.setting === "sandbox.repo" && v
                    ? github(v)
                    : `<pre class="value">${esc(display(v))}</pre>`
            return `<article class="field"><div class="row spread"><div class="row"><strong>${keyTitle}</strong><code>${esc(e.setting)}</code>
            ${e.from === "yours" ? '<span class="dev">My override</span>' : ""}${e.locked ? '<span class="badge">Locked</span>' : ""}${e.unknown ? '<span class="badge">Unknown</span>' : ""}</div>
            ${editable ? `<button class="btn" data-index="${entries.indexOf(e)}">${icon("pencil")} Edit</button>` : `<small class="row">${icon("lock-keyhole")} Read only</small>`}</div>
            <p class="muted">${esc(e.about)}</p><div class="row spread">${field}<small>${e.from === "yours" ? "Only you" : esc(e.from)}${editable && e.from !== "yours" ? (e.scope === "yours" ? " · Personalizable" : " · " + esc(e.scope)) : ""}</small></div></article>`
          })
          .join("") || empty(mine && !q ? "You’re using the shared settings for this profile." : section === "tags" && !q && !filter ? "No default tags configured yet." : "No matching settings."))
    }
    $("groups").onclick = (e) => {
      const b = e.target.closest("button")
      if (!b) return
      section = b.dataset.section ?? null
      search = filter = $("find").value = $("filter").value = ""
      render()
      $("groups").querySelector('[aria-pressed="true"]')?.scrollIntoView({ block: "nearest", inline: "nearest" })
      if ($("settings").getBoundingClientRect().top < 0) $("settings").scrollIntoView()
    }
    content.onclick = (e) => {
      if (e.target.closest("#add-tag")) return addTag(data, () => load().catch((err) => (content.innerHTML = errorBox(err))))
      if (e.target.closest("[data-switch]")) {
        filter = $("filter").value = filter === "mine" ? "personal" : "mine"
        search = $("find").value = ""
        return render()
      }
      const b = e.target.closest("[data-index]")
      if (b) edit(entries[b.dataset.index], data, () => load().catch((err) => (content.innerHTML = errorBox(err))))
    }
    render()
  }
  await load()
}

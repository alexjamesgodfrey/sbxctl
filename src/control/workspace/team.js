import { $, api, avatar, date, dialog, empty, esc, heading, icon, toast } from "./ui.js"

export async function team(el, ctx, refresh) {
  const [{ people, removed, admin, programs, domain }, kept] = await Promise.all([api("/v1/team"), api("/v1/team/settings").catch(() => null)])
  if (!el.isConnected) return
  const admins = people.filter((p) => p.admin).length
  const count = (n, one, many) => `${n} ${n === 1 ? one : many}`
  el.innerHTML =
    heading(
      "Team",
      `${count(people.length, "person", "people")} · ${count(admins, "admin", "admins")} · ${count(programs.length, "service account", "service accounts")}`,
      admin
        ? `<button class="btn primary" id="add-person">${icon("user-round-plus")} Add person</button>`
        : '<span class="badge">View only</span>',
    ) +
    `<div class="card">
    <div class="row spread inset">
      <input class="input" type="search" id="find" placeholder="Search name or email…" aria-label="Search people">
      <select class="select" id="role" aria-label="Filter role"><option value="">All roles</option><option>Admin</option><option>Member</option></select>
    </div>
    <ul id="people" class="people"></ul>
    ${domain ? `<div class="muted inset">Anyone at <b>${esc(domain)}</b> joins as a member when they first sign in.</div>` : ""}
    ${removed.length ? `<details class="inset removed"><summary>Removed (${removed.length})</summary><ul>${removed.map((r) => `<li><span>${r.name ? `<strong>${esc(r.name)}</strong> ${esc(r.emails.join(", "))}` : `${esc(r.emails.join(", "))}, from ${esc(r.person)}`}</span><span class="muted">${esc(date(r.at))} by ${esc(r.by)}</span></li>`).join("")}</ul></details>` : ""}
    </div>
    ${programs.length ? `<div class="section-head"><h2>Service accounts</h2></div><div class="grid">${programs.map((p) => `<div class="card profile"><strong class="row">${icon("bot")}${esc(p.name)}</strong><span class="muted">${esc(p.issuer)}</span></div>`).join("")}</div>` : ""}
    ${kept ? teamSettings(kept, admin) : ""}`
  const role = (p) => (p.admin ? "Admin" : "Member")
  function row(p, i) {
    const emails = p.emails
      .map(
        (email) =>
          `<li>${esc(email)}${admin && p.emails.length > 1 ? `<button class="btn btn-ghost" aria-label="Remove ${esc(email)} from ${esc(p.name)}" title="Remove this email" data-do="unmail" data-i="${i}" data-email="${esc(email)}">${icon("x")}</button>` : ""}</li>`,
      )
      .join("")
    const actions = admin
      ? `<button class="btn" data-do="mail" data-i="${i}">Add email</button>
        ${p.you ? "" : `<button class="btn" data-do="role" data-i="${i}">${p.admin ? "Make member" : "Make admin"}</button>`}
        ${people.length > 1 ? `<button class="btn" data-do="merge" data-i="${i}">Merge into…</button>` : ""}
        ${p.you ? "" : `<button class="btn btn-ghost" aria-label="Remove ${esc(p.name)}" title="Remove ${esc(p.name)}" data-do="remove" data-i="${i}">${icon("trash-2")}</button>`}`
      : ""
    return `<li class="person">${avatar(p.name, p.you ? ctx.picture : null)}
      <div class="who"><div class="row"><strong>${esc(p.name)}</strong>${p.you ? '<span class="badge">You</span>' : ""}<span class="badge ${p.admin ? "active" : ""}">${role(p)}</span></div>
        <ul class="emails">${emails}</ul>
        <div class="muted">${p.formerly?.length ? `Was ${esc(p.formerly.join(", "))} · ` : ""}${esc(date(p.at))} by ${esc(p.by)}</div></div>
      <div class="row person-actions">${actions}</div></li>`
  }
  function render() {
    const q = $("find").value.toLowerCase().trim()
    $("people").innerHTML =
      people
        .map((p, i) => (`${p.name} ${p.emails.join(" ")}`.toLowerCase().includes(q) && (!$("role").value || $("role").value === role(p)) ? row(p, i) : ""))
        .join("") || `<li>${empty("No one matches.")}</li>`
  }
  $("find").oninput = $("role").onchange = render
  render()
  if (!admin) return
  if (kept?.kept) wireSettings(refresh)
  const path = (p) => "/v1/team/" + encodeURIComponent(p.name)
  const done = (text) => {
    toast(text)
    refresh()
  }
  $("add-person").onclick = () =>
    dialog(
      "Add person",
      `<label>Email address<input class="input" required type="email" name="email" placeholder="ada@example.com"></label>
      <label>Name in sandboxes<input class="input" name="name" pattern="[a-z][a-z0-9_\\-]{0,31}" placeholder="From their email" autocapitalize="none" spellcheck="false"></label>
      <label>Role<select class="select" name="role"><option>Member</option><option>Admin</option></select></label>
      <p class="muted">Members sign in and use the profiles open to them. Admins also change people and shared settings.</p>
      <div class="callout warn">Access to ${esc(new URL(ctx.control).host)} starts immediately. No email is sent: you can copy an invitation next. Someone who is here by another email gets this one with “Add email” instead.</div>`,
      "Add person",
      async (data) => {
        const email = data.get("email").trim().toLowerCase()
        const name = data.get("name").trim()
        await api("/v1/team", "POST", { email, ...(name ? { name } : {}), ...(data.get("role") === "Admin" ? { admin: true } : {}) })
        done("Person added")
        setTimeout(() => invitation(ctx.control, email), 0)
      },
    )
  const acts = {
    mail: (p) =>
      dialog(
        "Add email",
        `<p>Whoever signs in with this email is <b>${esc(p.name)}</b>, with everything of theirs.</p>
        <label>Email address<input class="input" required type="email" name="email" placeholder="ada@example.com"></label>`,
        "Add email",
        async (data) => {
          await api(path(p) + "/emails", "POST", { email: data.get("email").trim().toLowerCase() })
          done("Email added")
        },
      ),
    unmail: (p, email) =>
      dialog(
        "Remove email",
        `<p><b>${esc(email)}</b> will no longer sign in as ${esc(p.name)}. They still sign in with ${esc(p.emails.filter((e) => e !== email).join(", "))}.</p>`,
        "Remove email",
        async () => {
          await api("/v1/team/emails/" + encodeURIComponent(email), "DELETE")
          done("Email removed")
        },
        true,
      ),
    role: (p) =>
      dialog(
        p.admin ? "Make member" : "Make admin",
        p.admin ? `<p><b>${esc(p.name)}</b> will no longer change people and shared settings.</p>` : `<p><b>${esc(p.name)}</b> will be able to add and remove people, and change every shared setting and secret.</p>`,
        p.admin ? "Make member" : "Make admin",
        async () => {
          await api(path(p), "PUT", { admin: !p.admin })
          done(p.admin ? `${p.name} is a member now` : `${p.name} is an admin now`)
        },
      ),
    remove: (p) =>
      dialog(
        "Remove person",
        `<p><b>${esc(p.name)}</b> (${esc(p.emails.join(", "))}) will no longer sign in. Their sandboxes stay in place.</p>`,
        "Remove person",
        async () => {
          await api(path(p), "DELETE")
          done(`${p.name} removed`)
        },
        true,
      ),
    merge,
  }
  // Two people there who are one: what `sbx team merge` does, shown first as a dry run.
  function merge(person) {
    const others = people.filter((p) => p !== person).map((p) => p.name)
    dialog(
      "Merge into another person",
      `<p>Everyone who signs in as <b>${esc(person.name)}</b> (${esc(person.emails.join(", "))}) will sign in as the person you choose, and their sandboxes, settings, secrets and sessions become that person's. Their sandboxes must be asleep.</p>
      <label>Merge into<select class="select" name="into">${others.map((n) => `<option>${esc(n)}</option>`).join("")}</select></label>`,
      "Show what it would do",
      async (data) => {
        const into = data.get("into")
        const url = path(person) + "/merge"
        const plan = await api(url, "POST", { into, dryRun: true })
        const given = plan.profiles.flatMap((p) => p.sandboxes.given.map((s) => `${s} (${p.profile})`))
        const settings = plan.profiles.flatMap((p) => p.settings?.moved ?? [])
        setTimeout(
          () =>
            dialog(
              `Merge ${plan.from} into ${plan.into}`,
              `<p>${esc(plan.emails.join(", "))} will sign in as <b>${esc(plan.into)}</b>.</p>
              ${plan.awake.length ? `<div class="callout warn">Awake, so it can't be done yet: ${esc(plan.awake.join(", "))}. Put them to sleep first.</div>` : ""}
              <p>Sandboxes given: ${esc(given.join(", ") || "none")}<br>Settings moved: ${esc(settings.join(", ") || "none")}<br>Also changed: ${esc(plan.changed.join(", ") || "nothing else")}</p>
              <p class="muted">Their secrets, sessions and board scopes move too. The package cache in their sandboxes starts empty under the new name.</p>`,
              "Merge",
              async () => {
                const merged = await api(url, "POST", { into })
                done(merged.done ? `${merged.from} is now ${merged.into}` : "Merged in part: run it again once what it said is put right")
              },
              true,
            ),
          0,
        )
      },
    )
  }
  $("people").onclick = (e) => {
    const button = e.target.closest("button")
    if (button) acts[button.dataset.do](people[button.dataset.i], button.dataset.email)
  }
}

function invitation(control, email) {
  const text = `You have access to sbx. Sign in with ${email} at ${control}/dashboard or run sbx login ${control}`
  dialog(
    "Share invitation",
    `<p>Access granted to ${esc(email)}. Send them these instructions.</p><textarea class="input" readonly>${esc(text)}</textarea>
    <a href="mailto:${encodeURIComponent(email)}?subject=Join%20sbx&body=${encodeURIComponent(text)}">Open email draft ↗</a>`,
    "Copy invitation",
    async () => {
      await navigator.clipboard.writeText(text)
      toast("Invitation copied")
    },
  )
}

/** The team's settings, kept on the control plane: each the same operation as `sbx team set`. */
function teamSettings(kept, admin) {
  const rows = kept.settings
    .map((s, i) => {
      const value = typeof s.value === "string" ? s.value : JSON.stringify(s.value)
      const own = s.from === "control plane"
      return `<tr><td><code>${esc(s.setting)}</code></td><td class="value"><code>${esc(value.length > 120 ? `${value.slice(0, 120)}…` : value)}</code></td><td>${esc(s.from)}</td>
        <td class="num">${admin && own && kept.kept ? `<button class="btn" data-set="${i}">Edit</button> <button class="btn btn-ghost" aria-label="Unset ${esc(s.setting)}" data-unset="${i}">${icon("trash-2")}</button>` : ""}</td></tr>`
    })
    .join("")
  const roles = kept.awsRoles
  return `<div class="section-head"><h2>Settings</h2>${admin && kept.kept ? `<button class="btn" id="add-setting">${icon("plus")} Add setting</button>` : ""}</div>
    <div class="card">
    ${kept.kept ? `<div class="muted inset">Every profile on this control plane is on these, kept here since ${esc(date(kept.kept.since))}. Its config file says only where they are kept and how people sign in.</div>` : `<div class="callout warn inset">No team settings are kept here yet: <code>sbx team settings import FILE</code>, run by an admin, puts them here.</div>`}
    <div class="table-wrap"><table id="team-settings" data-settings='${esc(JSON.stringify(kept.settings))}'><thead><tr><th>Setting</th><th>Value</th><th>From</th><th></th></tr></thead><tbody>${rows || `<tr><td colspan="4">${empty("No settings yet.")}</td></tr>`}</tbody></table></div>
    ${roles ? `<div class="inset"><strong>AWS roles</strong> under <code>${esc(roles.path)}</code>, ${esc(date(roles.at))}: ${roles.ok ? "as they should be" : "<b>not as they should be</b>"} · ${roles.roles.length} roles${roles.errors.length ? `<ul>${roles.errors.map((e) => `<li class="muted">refused: ${esc(e)}</li>`).join("")}</ul>` : ""}</div>` : ""}
    </div>`
}

function wireSettings(refresh) {
  const table = $("team-settings")
  if (!table) return
  const settings = JSON.parse(table.dataset.settings)
  const path = (key) => "/v1/team/settings/" + encodeURIComponent(key)
  const valueOf = (text) => {
    try {
      return JSON.parse(text)
    } catch {
      return text
    }
  }
  function edit(setting) {
    const current = setting ? (typeof setting.value === "string" ? setting.value : JSON.stringify(setting.value)) : ""
    dialog(
      setting ? "Edit setting" : "Add setting",
      `<label>Setting<input class="input" required name="key" placeholder="sandbox.cpu" value="${esc(setting?.setting)}" ${setting ? "readonly" : ""}></label>
      <label>Value<input class="input" required name="value" placeholder='8, "text", true, ["a"]' value="${esc(current)}"></label>
      <div class="callout warn">This changes every profile on this control plane, for every sandbox made after it.</div>`,
      setting ? "Update" : "Add",
      async (data) => {
        await api(path(data.get("key").trim()), "PUT", { value: valueOf(data.get("value")) })
        toast("Setting saved")
        refresh()
      },
    )
  }
  const add = $("add-setting")
  if (add) add.onclick = () => edit()
  table.onclick = (e) => {
    const button = e.target.closest("button")
    if (!button) return
    if (button.dataset.set) return edit(settings[button.dataset.set])
    const setting = settings[button.dataset.unset]
    dialog("Unset setting", `<p>Take <code>${esc(setting.setting)}</code> out of the team's settings? sbx's own default counts again.</p>`, "Unset", async () => {
      await api(path(setting.setting), "DELETE")
      toast("Setting unset")
      refresh()
    }, true)
  }
}

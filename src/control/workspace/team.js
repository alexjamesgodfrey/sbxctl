import { $, api, avatar, date, dialog, empty, esc, heading, icon, toast } from "./ui.js"

export async function team(el, ctx, refresh) {
  const [{ members, admin, programs, allowDomain }, kept] = await Promise.all([api("/v1/team"), api("/v1/team/settings").catch(() => null)])
  if (!el.isConnected) return
  const admins = members.filter((m) => m.admin).length
  el.innerHTML =
    heading(
      "Team",
      `${members.length} listed members · ${admins} admins · ${programs.length} service accounts`,
      admin
        ? `<button class="btn primary" id="invite">${icon("user-round-plus")} Invite member</button>`
        : '<span class="badge">View only</span>',
    ) +
    `<div class="card">
    <div class="row spread inset">
      <input class="input" type="search" id="find" placeholder="Search name or email…" aria-label="Search members">
      <select class="select" id="role" aria-label="Filter role"><option value="">All roles</option><option>Admin</option><option>Member</option></select>
    </div>
    <div class="table-wrap"><table><thead><tr><th>Member</th><th>Role</th><th>Managed by</th><th>Added</th><th></th></tr></thead><tbody id="people"></tbody></table></div>
    <div class="muted inset">${allowDomain ? `Everyone at <b>${esc(allowDomain)}</b> can also sign in. ` : ""}Change file-managed members in the control plane configuration.</div>
    </div>
    ${programs.length ? `<div class="section-head"><h2>Service accounts</h2></div><div class="grid">${programs.map((p) => `<div class="card profile"><strong class="row">${icon("bot")}${esc(p.name)}</strong><span class="muted">${esc(p.issuer)}</span></div>`).join("")}</div>` : ""}
    ${kept ? teamSettings(kept, admin) : ""}`
  const role = (m) => (m.admin ? "Admin" : "Member")
  const names = [...new Set(members.map((m) => m.name).filter(Boolean))]
  const self = (m) => m.email.toLowerCase() === ctx.email?.toLowerCase()
  function render() {
    const q = $("find").value.toLowerCase().trim()
    $("people").innerHTML =
      members
        .map((m, i) => {
          if (!`${m.name} ${m.email}`.toLowerCase().includes(q) || ($("role").value && $("role").value !== role(m))) return ""
          return `<tr><td><div class="row">${avatar(m.name || m.email, self(m) ? ctx.picture : null)}<div><strong>${esc(m.name || m.email)}</strong>${self(m) ? " · You" : ""}<div class="muted">${esc(m.email)}${m.formerly?.length ? ` · was ${esc(m.formerly.join(", "))}` : ""}</div></div></div></td>
        <td><span class="badge ${m.admin ? "active" : ""}">${role(m)}</span></td>
        <td>${esc(m.from)}</td><td>${esc(date(m.at))}${m.by ? `<div class="muted">by ${esc(m.by)}</div>` : ""}</td>
        <td class="num">${admin && m.name && names.some((n) => n !== m.name) ? `<button class="btn" data-merge="${i}">Merge into…</button> ` : ""}${admin && !self(m) && m.from === "control plane" ? `<button class="btn" data-edit="${i}">Edit</button> <button class="btn btn-ghost" aria-label="Remove ${esc(m.email)}" data-remove="${i}">${icon("trash-2")}</button>` : ""}</td></tr>`
        })
        .join("") || `<tr><td colspan="5">${empty("No matching members.")}</td></tr>`
  }
  $("find").oninput = $("role").onchange = render
  render()
  if (!admin) return
  if (kept?.kept) wireSettings(refresh)
  const path = (m) => "/v1/team/" + encodeURIComponent(m.email)
  function edit(member) {
    const form = dialog(
      member ? "Edit member" : "Invite member",
      `<label>Email address<input class="input" required type="email" name="email" placeholder="alex@example.com" value="${esc(member?.email)}" ${member ? "readonly" : ""}></label>
      <label>Sandbox username<input class="input" name="name" pattern="[a-z][a-z0-9_\\-]{0,31}" placeholder="Derived from email" value="${esc(member?.name)}" ${member ? "required" : ""}></label>
      <label>Role<select class="select" name="role"><option>Member</option><option ${member?.admin ? "selected" : ""}>Admin</option></select></label>
      <p class="muted" id="permission"></p><div class="callout warn">This changes live access to ${esc(new URL(ctx.control).host)}.${member ? "" : " Access starts immediately. No email is sent. You can copy an invitation after adding them."}</div>`,
      member ? "Update access" : "Grant access",
      async (data) => {
        const email = data.get("email").trim().toLowerCase()
        if (!member && (await api("/v1/team")).members.some((m) => m.email.toLowerCase() === email))
          throw Error("Already on the team. Edit their access instead.")
        const name = data.get("name").trim()
        await api(member ? path(member) : "/v1/team", member ? "PUT" : "POST", {
          email,
          admin: data.get("role") === "Admin",
          ...(name ? { name } : {}),
        })
        toast(member ? "Access updated" : "Member added")
        refresh()
        if (!member) setTimeout(() => invitation(ctx.control, email), 0)
      },
    )
    const explain = () =>
      ($("permission").textContent =
        form.elements.namedItem("role").value === "Admin"
          ? "Admins can grant access and change shared configuration."
          : "Members can sign in and use the profiles that admit them.")
    form.onchange = explain
    explain()
  }
  $("invite").onclick = () => edit()
  // One person with two emails (two names) made one: what `sbx team merge` does, shown first as a dry run.
  function merge(member) {
    const others = names.filter((n) => n !== member.name)
    dialog(
      "Merge into another person",
      `<p>Everyone who signs in as <b>${esc(member.name)}</b> (${esc(members.filter((m) => m.name === member.name).map((m) => m.email).join(", "))}) will sign in as the person you choose, and their sandboxes, settings, secrets and sessions become that person's. Their sandboxes must be asleep.</p>
      <label>Merge into<select class="select" name="into">${others.map((n) => `<option>${esc(n)}</option>`).join("")}</select></label>`,
      "Show what it would do",
      async (data) => {
        const into = data.get("into")
        const url = path(member) + "/merge"
        const plan = await api(url, "POST", { into, dryRun: true })
        const given = plan.profiles.flatMap((p) => p.sandboxes.given.map((s) => `${s} (${p.profile})`))
        const settings = plan.profiles.flatMap((p) => p.settings?.moved ?? [])
        setTimeout(
          () =>
            dialog(
              `Merge ${esc(plan.from)} into ${esc(plan.into)}`,
              `<p>${esc(plan.emails.join(", "))} will sign in as <b>${esc(plan.into)}</b>.</p>
              ${plan.awake.length ? `<div class="callout warn">Awake, so it can't be done yet: ${esc(plan.awake.join(", "))}. Put them to sleep first.</div>` : ""}
              <p>Sandboxes given: ${esc(given.join(", ") || "none")}<br>Settings moved: ${esc(settings.join(", ") || "none")}<br>Also changed: ${esc(plan.changed.join(", ") || "nothing else")}</p>
              <p class="muted">Their secrets, sessions and board scopes move too. The package cache in their sandboxes starts empty under the new name.</p>`,
              "Merge",
              async () => {
                const done = await api(url, "POST", { into })
                toast(done.done ? `${done.from} is now ${done.into}` : "Merged in part: run it again once what it said is put right")
                refresh()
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
    if (!button) return
    if (button.dataset.merge) return merge(members[button.dataset.merge])
    if (button.dataset.edit) return edit(members[button.dataset.edit])
    const member = members[button.dataset.remove]
    dialog(
      "Remove member",
      `<p>Remove ${esc(member.email)} from the live team? Their sandboxes stay in place.${allowDomain ? " Domain access still applies." : ""}</p>`,
      "Remove member",
      async () => {
        await api(path(member), "DELETE")
        toast("Team entry removed")
        refresh()
      },
      true,
    )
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
    ${kept.kept ? `<div class="muted inset">Every profile on this control plane is on these, kept here since ${esc(date(kept.kept.since))}. Its config file says only where they are kept and how people sign in.</div>` : `<div class="callout warn inset">No team settings are kept here yet: <code>sbx team settings import FILE</code> on the control plane's machine puts them here.</div>`}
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

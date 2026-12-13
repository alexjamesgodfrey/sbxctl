import { $, api, avatar, date, dialog, empty, esc, heading, icon, toast } from "./ui.js"

export async function team(el, ctx, refresh) {
  const { members, admin, programs, allowDomain } = await api("/v1/team")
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
    ${programs.length ? `<div class="section-head"><h2>Service accounts</h2></div><div class="grid">${programs.map((p) => `<div class="card profile"><strong class="row">${icon("bot")}${esc(p.name)}</strong><span class="muted">${esc(p.issuer)}</span></div>`).join("")}</div>` : ""}`
  const role = (m) => (m.admin ? "Admin" : "Member")
  const self = (m) => m.email.toLowerCase() === ctx.email?.toLowerCase()
  function render() {
    const q = $("find").value.toLowerCase().trim()
    $("people").innerHTML =
      members
        .map((m, i) => {
          if (!`${m.name} ${m.email}`.toLowerCase().includes(q) || ($("role").value && $("role").value !== role(m))) return ""
          return `<tr><td><div class="row">${avatar(m.name || m.email, self(m) ? ctx.picture : null)}<div><strong>${esc(m.name || m.email)}</strong>${self(m) ? " · You" : ""}<div class="muted">${esc(m.email)}</div></div></div></td>
        <td><span class="badge ${m.admin ? "active" : ""}">${role(m)}</span></td>
        <td>${esc(m.from)}</td><td>${esc(date(m.at))}${m.by ? `<div class="muted">by ${esc(m.by)}</div>` : ""}</td>
        <td class="num">${admin && !self(m) && m.from === "control plane" ? `<button class="btn" data-edit="${i}">Edit</button> <button class="btn btn-ghost" aria-label="Remove ${esc(m.email)}" data-remove="${i}">${icon("trash-2")}</button>` : ""}</td></tr>`
        })
        .join("") || `<tr><td colspan="5">${empty("No matching members.")}</td></tr>`
  }
  $("find").oninput = $("role").onchange = render
  render()
  if (!admin) return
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
  $("people").onclick = (e) => {
    const button = e.target.closest("button")
    if (!button) return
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

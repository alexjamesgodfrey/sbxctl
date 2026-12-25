import { $, api, date, dialog, empty, errorBox, esc, heading, icon, toast } from "./ui.js"

const base = (profile) => "/v1/profiles/" + encodeURIComponent(profile) + "/webhooks"
const path = (hook, more = "") => base(hook.profile) + "/" + encodeURIComponent(hook.name) + more
const tone = { succeeded: "active", failed: "bad", queued: "", running: "", ignored: "" }
const status = (d) => `<span class="badge ${tone[d.status] ?? ""}">${esc(d.status)}</span>`
const does = (hook) =>
  hook.action === "run"
    ? "Starts a run in a new sandbox"
    : hook.action === "schedule"
    ? "Starts a run of the profile's schedule"
    : `Wakes <strong>${esc(hook.sandbox)}</strong>${hook.command ? ` and runs <code>${esc(hook.command.length > 90 ? hook.command.slice(0, 90) + "…" : hook.command)}</code>` : ""}`

export async function webhooks(el, ctx, refresh) {
  const [{ profiles, defaultProfile }, inventory] = await Promise.all([
    api("/v1/profiles"),
    api("/v1/dashboard/sandboxes").catch(() => ({ sandboxes: [] })),
  ])
  // A profile open to others only is listed for an admin, who can't act in it.
  const problems = []
  const kept = (
    await Promise.all(
      profiles
        .filter((p) => p.open !== false)
        .map((p) => api(base(p.name) + "?services=true").catch((e) => void problems.push(Error(`${p.name}: ${e.message}`)))),
    )
  ).filter(Boolean)
  const hooks = kept.flatMap((one) => one.webhooks)
  // Which services each profile takes webhooks from: its webhooks plugin's, and what its other plugins add.
  const services = Object.fromEntries(kept.map((one) => [one.profile, one.services ?? []]))
  const service = (profile, id) => services[profile]?.find((one) => one.id === id)
  const names = kept.filter((one) => one.on).map((one) => one.profile)
  if (!el.isConnected) return
  const sandboxes = (profile) => inventory.sandboxes.filter((s) => s.metadata?.profile === profile).map((s) => s.name)
  const paused = hooks.filter((h) => !h.enabled).length
  el.innerHTML =
    heading(
      "Webhooks",
      `${hooks.length} ${hooks.length === 1 ? "webhook" : "webhooks"}${paused ? ` · ${paused} paused` : ""}`,
      names.length ? `<button class="btn primary" id="add-webhook">${icon("plus")} Add webhook</button>` : "",
    ) +
    problems.map(errorBox).join("") +
    (names.length || !kept.length ? "" : `<div class="callout warn">Webhooks are off in every profile open to you. ${ctx.admin ? "Turn them on for everyone with the team setting <code>webhooks.enabled</code>, or for one profile in its configuration." : "An admin turns them on: the setting <code>webhooks.enabled</code>."}</div>`) +
    `<div class="card"><ul id="webhooks" class="people">${hooks.map(row).join("") || `<li>${empty("No webhooks yet. One wakes a sandbox, or starts a run, when a service sends to it.")}</li>`}</ul></div>`

  function row(hook, i) {
    const on = names.includes(hook.profile)
    const mine = on && (!hook.owner || hook.owner === ctx.person)
    const last = hook.lastDelivery
    // Refused since the last one that was good: most often the secret is not the same on both sides.
    const refused = hook.lastRefused && (!last || hook.lastRefused.at > last.receivedAt) ? hook.lastRefused : null
    return `<li class="person webhook"><span class="tile">${icon("webhook")}</span>
      <div class="who"><div class="row"><strong>${esc(hook.name)}</strong><a class="badge" href="#config/${encodeURIComponent(hook.profile)}">${esc(hook.profile)}</a>${hook.enabled ? "" : '<span class="badge">Paused</span>'}${names.includes(hook.profile) ? "" : '<span class="badge">Off in this profile</span>'}</div>
        <div>${does(hook)}</div>
        <div class="row hook-url"><code>${esc(hook.url)}</code><button class="btn btn-ghost" data-do="copy" data-i="${i}" aria-label="Copy the address of ${esc(hook.name)}" title="Copy address">${icon("copy")}</button></div>
        <div class="muted">${esc(service(hook.profile, hook.verify)?.name ?? hook.verify)} · ${hook.events.length ? esc(hook.events.join(", ")) : "every event"} · ${hook.perHour ? `${hook.perHour} an hour at most` : "no limit"}${hook.owner ? ` · by ${esc(hook.owner)}` : ""}</div>
        ${last ? `<div class="row muted">${status(last)}${esc(last.event ?? "")} ${esc(date(last.receivedAt))}</div>${last.error ? `<div class="muted">${esc(last.error)}</div>` : ""}` : '<div class="muted">Nothing has arrived yet</div>'}
        ${refused ? `<div class="callout warn">Refused ${esc(date(refused.at))}: ${esc(refused.why)}</div>` : ""}</div>
      <div class="row person-actions"><button class="btn" data-do="deliveries" data-i="${i}">Deliveries</button>
        ${mine && hook.enabled ? `<button class="btn" data-do="test" data-i="${i}">Test</button>` : ""}
        ${mine ? `<button class="btn" data-do="edit" data-i="${i}">Edit</button>` : ""}
        ${mine || (on && ctx.admin) ? `<button class="btn" data-do="pause" data-i="${i}">${hook.enabled ? "Pause" : "Resume"}</button>` : ""}
        ${mine || ctx.admin || !hook.owner || hook.owner === ctx.person ? `<button class="btn btn-ghost" data-do="remove" data-i="${i}" aria-label="Remove ${esc(hook.name)}" title="Remove ${esc(hook.name)}">${icon("trash-2")}</button>` : ""}</div></li>`
  }

  const done = (text) => {
    toast(text)
    refresh()
  }
  const acts = {
    copy: (hook) => navigator.clipboard.writeText(hook.url).then(() => toast("Address copied"), () => toast("Could not copy: select the address instead")),
    deliveries,
    edit: (hook) => editor(hook),
    test: (hook) =>
      dialog(
        `Test ${hook.name}`,
        `<p>${does(hook)}, as if this had arrived. It does the real thing.</p>
        <label>Body (JSON)<textarea class="input mono" name="body">{ "test": true }</textarea></label>`,
        "Send test",
        async (data) => {
          let body
          try {
            body = JSON.parse(data.get("body"))
          } catch {
            throw Error("Enter valid JSON.")
          }
          await api(path(hook, "/test"), "POST", { body })
          setTimeout(() => deliveries(hook), 0)
        },
      ),
    pause: async (hook) => {
      try {
        await api(path(hook), "PATCH", hook.enabled ? { pause: true } : { resume: true })
        done(hook.enabled ? `${hook.name} paused` : `${hook.name} resumed`)
      } catch (e) {
        toast(e.message)
      }
    },
    remove: (hook) =>
      dialog(
        "Remove webhook",
        `<p>The address of <b>${esc(hook.name)}</b> stops working for good, and what is waiting for it is dropped.</p>`,
        "Remove webhook",
        async () => {
          await api(path(hook), "DELETE")
          done(`${hook.name} removed`)
        },
        true,
      ),
  }
  $("webhooks").onclick = (e) => {
    const button = e.target.closest("button")
    if (button) acts[button.dataset.do](hooks[button.dataset.i])
  }
  if ($("add-webhook")) $("add-webhook").onclick = () => editor()

  function editor(hook) {
    const option = (value, text, chosen) => `<option value="${esc(value)}"${value === chosen ? " selected" : ""}>${esc(text)}</option>`
    const profile = hook?.profile ?? (names.includes(defaultProfile) ? defaultProfile : names[0])
    const form = dialog(
      hook ? `Edit ${hook.name}` : "Add webhook",
      `${
        hook
          ? ""
          : `<label>Name<input class="input" name="name" required pattern="[a-z][a-z0-9\\-]{0,47}" placeholder="deploy-finished" autocapitalize="none" spellcheck="false"></label>
      <label>Profile<select class="select" name="profile">${names.map((n) => option(n, n, profile)).join("")}</select></label>`
      }
      <label>When something arrives<select class="select" name="action">${option("wake", "Wake a sandbox", hook?.action)}${option("run", "Start a run in a new sandbox", hook?.action)}${option("schedule", "Start the profile's scheduled job", hook?.action)}</select></label>
      <div class="hook-part" data-for="wake"><label>Sandbox<input class="input" name="sandbox" list="hook-sandboxes" required value="${esc(hook?.sandbox)}" autocomplete="off" autocapitalize="none" spellcheck="false"></label><datalist id="hook-sandboxes"></datalist>
      <label>Then run (optional)<textarea class="input mono short" name="command" placeholder='jq -r .event "$SBX_INPUT"'>${esc(hook?.command)}</textarea></label>
      <p class="muted">A shell command in the sandbox. The request is JSON in the file <code>$SBX_INPUT</code>: event, headers and body.</p></div>
      <p class="muted hook-part" data-for="run">The profile's <code>endpoint.command</code> runs in a sandbox of its own, with the request in <code>$SBX_INPUT</code>, within the endpoint's limits.</p>
      <p class="muted hook-part" data-for="schedule">A run of the profile's <code>[schedule]</code>, as its cron line makes one. It does not get the request. Only the schedule's owner can make this.</p>
      <label>Sent by<select class="select" name="verify"></select></label>
      <label data-header>Header (optional)<input class="input" name="header" pattern="[A-Za-z0-9\\-]{1,100}" value="${esc(hook?.header)}" placeholder="X-Signature"></label>
      <label>Events (optional)<input class="input" name="events" value="${esc(hook?.events.join(", "))}" placeholder="push, pull_request.opened"></label>
      <label>At most in an hour (0: no limit)<input class="input" name="perHour" type="number" min="0" max="10000" required value="${hook ? (hook.perHour ?? 0) : 60}"></label>
      <label>${hook ? "New secret (optional)" : "Secret (optional)"}<input class="input" name="secret" type="password" minlength="16" maxlength="512" autocomplete="off" placeholder="${hook ? "Leave empty to keep the one it has" : "Leave empty to have one made"}"></label>
      <p class="muted" id="hook-note"></p>`,
      hook ? "Save" : "Add webhook",
      async (data) => {
        const wake = data.get("action") === "wake"
        const command = (data.get("command") ?? "").trim()
        const events = data.get("events").split(/[\s,]+/).filter(Boolean)
        const secret = data.get("secret").trim()
        const header = (data.get("header") ?? "").trim()
        const input = {
          ...(wake ? { wake: data.get("sandbox").trim() } : { [data.get("action")]: true }),
          ...(wake && command ? { command } : hook?.command && wake ? { noCommand: true } : {}),
          verify: data.get("verify"),
          perHour: Number(data.get("perHour")),
          ...(form.elements.header.disabled ? {} : { header }),
          ...(events.length ? { event: events } : hook ? { anyEvent: true } : {}),
          ...(secret ? { secret } : hook && hook.verify !== data.get("verify") ? { newSecret: true } : {}),
        }
        const answer = hook
          ? await api(path(hook), "PATCH", input)
          : await api(base(data.get("profile")), "POST", { name: data.get("name").trim(), ...input })
        done(hook ? "Webhook saved" : "Webhook added")
        if (!hook || answer.secret) setTimeout(() => connect(answer.webhook, answer.secret, service(answer.webhook.profile, answer.webhook.verify), Boolean(secret)), 0)
      },
    )
    let listed
    form.onchange = () => {
      const chosen = hook?.profile ?? form.elements.profile.value
      if (listed !== chosen) {
        const before = form.elements.verify.value || hook?.verify || "github"
        form.elements.verify.innerHTML = services[chosen].map((one) => option(one.id, one.name, before)).join("")
        listed = chosen
      }
      const action = form.elements.action.value
      for (const part of form.querySelectorAll(".hook-part")) {
        part.hidden = part.dataset.for !== action
        for (const input of part.querySelectorAll("input, textarea")) input.disabled = part.hidden
      }
      const verify = form.elements.verify.value
      const header = form.querySelector("[data-header]")
      const from = service(chosen, verify)
      header.hidden = !from?.takesHeader
      form.elements.header.disabled = header.hidden
      $("hook-note").textContent = from ? from.setup + (from.secretFrom === "service" ? " Add the webhook first to get its address, then give the secret with Edit." : "") : ""
      $("hook-sandboxes").innerHTML = sandboxes(chosen).map((n) => `<option value="${esc(n)}">`).join("")
    }
    form.onchange()
  }
}

/** The address and, this once, the secret. */
function connect(hook, secret, from, given) {
  const field = (label, name, value) => `<label>${label}<span class="row copy-row"><input class="input mono" readonly name="${name}" value="${esc(value)}"><button type="button" class="btn" data-copy="${name}">${icon("copy")} Copy</button></span></label>`
  const form = dialog(
    `Connect ${hook.name}`,
    `<p>${esc(from?.setup)}</p>
    ${field("Address", "url", hook.url)}
    ${hook.warning ? `<div class="callout warn">${esc(hook.warning)}</div>` : ""}
    ${from?.secretFrom === "service" && !given ? `<div class="callout warn">${esc(from.name)} makes its own secret. Nothing it sends is taken until you give that with Edit.</div>` : secret ? `${field("Secret", "secret", secret)}<div class="callout warn">The secret is not shown again. Whoever has it and the address can make this webhook act.</div>` : ""}`,
    "Done",
    async () => {},
  )
  form.onclick = async (e) => {
    const button = e.target.closest("[data-copy]")
    if (!button) return
    const input = form.elements[button.dataset.copy]
    try {
      await navigator.clipboard.writeText(input.value)
      toast("Copied")
    } catch {
      input.select()
    }
  }
}

/** What arrived, read again while something is still under way. */
function deliveries(hook) {
  const form = dialog(`Deliveries to ${hook.name}`, '<div id="deliveries" aria-live="polite">Loading…</div>')
  const list = form.querySelector("#deliveries")
  async function load() {
    if (!form.isConnected || !$("dialog").open) return
    try {
      const { deliveries: all } = await api(path(hook, "/deliveries"))
      if (!form.isConnected) return
      const opened = new Set([...list.querySelectorAll("details[open]")].map((d) => d.dataset.id))
      list.innerHTML =
        all
          .slice(0, 50)
          .map(
            (d) => `<details class="change" data-id="${esc(d.id)}"${opened.has(d.id) ? " open" : ""}><summary>${status(d)} ${esc(d.event ?? "no event")} <span class="muted">${esc(date(d.receivedAt))}</span></summary>
        ${d.error ? `<p>${esc(d.error)}</p>` : ""}${d.run ? `<p class="muted">Run <code>${esc(d.run)}</code></p>` : ""}${d.output ? `<pre class="value">${esc(d.output)}</pre>` : ""}<p class="muted"><code>${esc(d.id)}</code></p></details>`,
          )
          .join("") || empty("Nothing has arrived yet.")
      if (all.some((d) => d.status === "queued" || d.status === "running")) setTimeout(load, 2000)
    } catch (e) {
      list.innerHTML = errorBox(e)
    }
  }
  load()
}

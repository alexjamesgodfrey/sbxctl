import marks from "./marks.js"
export const $ = (id) => document.getElementById(id)
export const esc = (value) =>
  String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c])
const assets = new URL(".", import.meta.url).pathname
export const icon = (name) => `<i aria-hidden="true" style="--icon:url('${assets}icons/${name}.svg')"></i>`
export const logo = (name) => `<img class="logo" alt="" src="${assets}logos/${name}.svg">`
export const date = (at) => (at ? new Date(at).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "—")
export const empty = (text) => `<div class="empty">${esc(text)}</div>`
export const errorBox = (e) => `<div class="callout error" role="alert">${esc(e.message)}</div>`
export const avatar = (name, picture) =>
  `<span class="avatar">${esc(name?.slice(0, 2).toUpperCase())}${picture ? `<img src="${esc(picture)}" alt="" referrerpolicy="no-referrer" hidden>` : ""}</span>`
export const title = (name) => name.replaceAll("_", " ").replace(/^./, (s) => s.toUpperCase())
export const heading = (label, note, actions = "") =>
  `<div class="row spread heading"><div><h1>${esc(label)}</h1><div class="subtitle">${esc(note)}</div></div><div class="row">${actions}</div></div>`

export function slug(repo) {
  return String(repo ?? "")
    .trim()
    .replace(/^(?:https?:\/\/github.com\/|git@github.com:|ssh:\/\/git@github.com\/)/i, "")
    .replace(/\/$/, "")
    .replace(/\.git$/, "")
    .match(/^[\w.-]+\/[\w.-]+$/)?.[0]
}

export function github(repo) {
  const [source, branch] = String(repo || "").split("#")
  const path = slug(source)
  if (!path || path.split("/").some((s) => /^\.+$/.test(s))) return esc(repo || "No repository")
  return `<a class="repo" target="_blank" rel="noopener noreferrer" href="https://github.com/${esc(path)}">${mark("github")}${esc(path)}${icon("arrow-up-right")}</a>${branch ? `<span class="badge mono">${esc(branch)}</span>` : ""}`
}

export async function api(path, method = "GET", body = {}) {
  if (assets.startsWith("/dashboard/assets/")) {
    if (path === "/sign-out") path = "/dashboard/sign-out"
    else if (path.startsWith("/v1/dashboard/")) path = path.replace("/v1/dashboard/", "/dashboard/api/")
    else path = "/dashboard/workspace" + path
  }
  const r = await fetch(
    path,
    method === "GET"
      ? {}
      : {
          method,
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        },
  )
  const data = await r.json().catch(() => null)
  if (!r.ok || !data)
    throw new Error(r.status === 401 ? "Session expired. Reload to sign in again." : data?.error || `Request failed (HTTP ${r.status})`)
  return data
}

export function toast(text) {
  $("toast").textContent = text
  $("toast").hidden = false
  clearTimeout(toast.timer)
  toast.timer = setTimeout(() => ($("toast").hidden = true), 4500)
}

export function dialog(name, content, action, submit, danger = false) {
  const modal = $("dialog")
  modal.innerHTML = `<form><div class="row spread"><h2>${esc(name)}</h2><button type="button" class="btn btn-ghost cancel" aria-label="Close">${icon("x")}</button></div>
    ${content}<div id="form-error" role="alert"></div>
    <div class="row end"><button type="button" class="btn cancel">Cancel</button>${action ? `<button type="submit" class="btn ${danger ? "danger" : "primary"}">${esc(action)}</button>` : ""}</div></form>`
  modal.querySelectorAll(".cancel").forEach((b) => (b.onclick = () => modal.close()))
  const form = modal.querySelector("form")
  form.onsubmit = async (e) => {
    e.preventDefault()
    if (!submit || form.inert) return
    const data = new FormData(form)
    form.inert = true
    form.setAttribute("aria-busy", "true")
    try {
      await submit(data)
      modal.close()
    } catch (error) {
      $("form-error").innerHTML = errorBox(error)
    } finally {
      form.inert = false
      form.removeAttribute("aria-busy")
    }
  }
  modal.oncancel = (e) => {
    if (form.inert) e.preventDefault()
  }
  modal.showModal()
  return form
}

export const markInfo = (key) => Object.hasOwn(marks, key) ? marks[key] : undefined
export function mark(key) {
  const entry = markInfo(key)
  if (!entry) return icon("settings")
  if (entry.asset.startsWith("icons/")) return icon(entry.asset.slice(6, -4))
  return `<img class="logo${entry.mono ? " on-light mono" : entry.lightBackground ? " on-light" : ""}" alt="" src="${assets}${entry.asset}">`
}

export function skeleton(page) {
  const line = (w) => `<span class="bone" style="width:${w}%"></span>`
  const repeat = (n, markup) => markup.repeat(n)
  const head = `<div class="heading row spread"><div class="sk-title">${line(45)}${line(93)}</div>${line(12)}</div>`
  const rows = (n) => repeat(n, `<div class="row sk-row">${line(40)}${line(21)}${line(17)}</div>`)
  const cards = `<div class="grid">${repeat(6, `<div class="card profile">${line(63)}${line(35)}${line(53)}</div>`)}</div>`
  const settings = `<div class="card inset sk-summary">${line(22)}${rows(1)}${line(35)}</div>
    <div class="layout"><div class="sk-nav">${repeat(9, line(85))}</div><div class="quick">${repeat(4, `<div class="card inset">${line(42)}${rows(4)}</div>`)}</div></div>`
  const content = {
    team: head + `<div class="card inset">${rows(7)}</div>`,
    webhooks: head + `<div class="card inset">${rows(4)}</div>`,
    repos: head + cards,
    overview: head + '<div class="card sk-map"></div>' + cards,
    config: head + settings,
    settings,
    history: rows(4),
  }
  return `<div class="skeleton" role="status" aria-label="Loading ${page}" aria-busy="true">${content[page]}</div>`
}

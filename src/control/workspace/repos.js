import { esc, github, icon, logo, slug } from "./ui.js"

// A sandbox clones each repository under /work/<last path component>.
export function checkRepos(primary, extra) {
  const seen = new Set()
  const directories = new Set()
  for (const repo of [primary, ...extra].filter(Boolean)) {
    const [source, branch, more] = repo.split("#")
    if (branch !== undefined && (repo === primary || !/^[^-\s#][^\s#]*$/.test(branch) || more !== undefined))
      throw Error("Use #branch only on additional repositories, with no spaces.")
    const name = slug(source)
    if (!name && !/^(?:https?:\/\/[^/@\s]+\/|git@[^:\s]+:|ssh:\/\/(?:git@)?[^/@\s]+\/)\S+$/.test(source))
      throw Error("Use owner/repository or a Git URL without credentials.")
    const key = name?.toLowerCase() || source
    const dir = key
      .replace(/\/+$/, "")
      .split("/")
      .pop()
      .replace(/\.git$/, "")
    if (!dir || /^\.+$/.test(dir) || name?.split("/").some((s) => /^\.+$/.test(s))) throw Error("Enter a valid repository path.")
    if (seen.has(key)) throw Error("This repository is already included.")
    if (directories.has(dir)) throw Error("Two repositories would use the same folder under /work.")
    seen.add(key)
    directories.add(dir)
  }
}

const repoRow = (repo) => `<div class="repo-row">${logo("github-icon")}
  <input class="input" name="extra" aria-label="Additional repository" placeholder="owner/repository" value="${esc(repo)}">
  <button class="btn btn-ghost" type="button" data-remove-repo aria-label="Remove repository">${icon("x")}</button></div>`

export function repoFields(repos) {
  return `<div class="repo-fields"><div class="row spread"><strong>Additional repositories</strong>
    <button type="button" data-add-repo class="btn">${icon("plus")} Add repository</button></div>
    <div data-rows>${repos.map(repoRow).join("")}</div>
    <small>Use owner/repo#branch to pin a branch. Each repository opens as a separate project in T3 Code.</small></div>`
}

export function bindRepos(form) {
  const rows = form.querySelector("[data-rows]")
  form.querySelector("[data-add-repo]").onclick = () => {
    rows.insertAdjacentHTML("beforeend", repoRow(""))
    rows.lastElementChild.querySelector("input").focus()
  }
  rows.onclick = (e) => e.target.closest("[data-remove-repo]")?.closest(".repo-row").remove()
}

export const extraRepos = (data) =>
  data
    .getAll("extra")
    .map((s) => s.trim())
    .filter(Boolean)

export function repoList(primary, extra) {
  return `<div class="repo-list">${
    [primary, ...extra]
      .map((repo, i) =>
        repo ? `<div class="row">${github(repo)}${i === 0 && extra.length ? '<small class="badge">Primary</small>' : ""}</div>` : "",
      )
      .join("") || "<small>No repository</small>"
  }</div>`
}

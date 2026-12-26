/** The dashboard's files over the line: kept by the browser, compressed when asked, never old after a deploy. */
import { expect, test } from "bun:test"
import { gunzipSync } from "node:zlib"
import { assetBase, assetOf, compressed, serveAsset, takesGzip } from "../src/control/dashboard-assets.ts"
import { asset, assetNames, identityPage, workspacePage } from "../src/control/workspace.ts"

const base = await assetBase()
const get = (path: string, headers: Record<string, string> = {}) => serveAsset(new Request(`https://sbx.example.com${path}`, { headers }), assetOf(path))
const bytes = async (response: Response) => Buffer.from(await response.arrayBuffer())

test("a page names its files under a hash of them, and only those are kept without asking again", async () => {
  expect(base).toMatch(/^\/dashboard\/assets\/[0-9a-f]{16}\/$/)
  expect(await assetBase()).toBe(base)
  const page = await workspacePage({}, base).text()
  expect(page).toContain(`href="${base}style.css"`)
  expect(page).toContain(`"assets":"${base}"`)
  expect(page).toContain('ctx.assets + "app.js"')
  expect(await identityPage("https://id.example.com", false, base).text()).toContain(`${base}inter.woff2`)
  expect((await get(`${base}app.js`)).headers.get("cache-control")).toBe("private, max-age=31536000, immutable")
  // A page from before a deploy, or from a server that is already newer: today's file, not kept under that name.
  for (const path of ["/dashboard/assets/app.js", "/dashboard/assets/0123456789abcdef/app.js"]) {
    const answer = await get(path)
    expect(answer.status).toBe(200)
    expect(answer.headers.get("cache-control")).toBe("private, no-cache")
    expect(await bytes(answer)).toEqual(await bytes(asset("app.js")))
  }
})

test("every file is the same compressed and not, with its type", async () => {
  for (const name of assetNames) {
    const file = asset(name)
    const body = await bytes(file)
    const plain = await get(base + name)
    expect(plain.headers.get("content-encoding"), name).toBeNull()
    expect(plain.headers.get("content-type"), name).toBe(name === "marks.js" ? "text/javascript" : name.endsWith(".js") ? "text/javascript;charset=utf-8" : name.endsWith(".css") ? "text/css;charset=utf-8" : name.endsWith(".svg") ? "image/svg+xml" : name.endsWith(".png") ? "image/png" : "font/woff2")
    expect(plain.headers.get("x-content-type-options"), name).toBe("nosniff")
    expect(await bytes(plain), name).toEqual(body)
    const asked = await get(base + name, { "accept-encoding": "gzip, br" })
    expect(asked.headers.get("vary"), name).toBe("accept-encoding")
    const small = /\.(png|woff2)$/.test(name) || body.length < 1000
    expect(asked.headers.get("content-encoding"), name).toBe(small ? null : "gzip")
    const sent = await bytes(asked)
    expect(small ? sent : gunzipSync(sent), name).toEqual(body)
    if (!small) expect(sent.length, name).toBeLessThan(body.length)
  }
  expect((await get(`${base}nothing.js`)).status).toBe(404)
  expect((await get(`${base}toString`)).status).toBe(404)
})

test("a file the browser has is not sent again, however a proxy wrote its tag", async () => {
  const first = await get("/dashboard/assets/style.css", { "accept-encoding": "gzip" })
  const tag = first.headers.get("etag")!
  for (const asked of [tag, tag.replace("W/", ""), `"other", ${tag}`, "*"]) {
    const answer = await get("/dashboard/assets/style.css", { "if-none-match": asked })
    expect(answer.status, asked).toBe(304)
    expect(answer.headers.get("etag")).toBe(tag)
    expect((await bytes(answer)).length).toBe(0)
  }
  expect((await get("/dashboard/assets/style.css", { "if-none-match": '"other"' })).status).toBe(200)
  expect((await get("/dashboard/assets/app.js", { "if-none-match": tag })).status).toBe(200)
})

test("only who says so is sent gzip", async () => {
  const takes = (value?: string) => takesGzip(new Request("https://sbx.example.com", value === undefined ? {} : { headers: { "accept-encoding": value } }))
  for (const yes of ["gzip", "br, GZIP;q=0.5", "gzip;q=1.0, *;q=0"]) expect(takes(yes), yes).toBe(true)
  for (const no of [undefined, "", "identity", "br", "gzip;q=0", "gzip; q=0.000", "*", "xgzip"]) expect(takes(no), String(no)).toBe(false)

  const answer = (status = 200, size = 5000) => new Response("a".repeat(size), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } })
  const gzip = new Request("https://sbx.example.com", { headers: { "accept-encoding": "gzip" } })
  const sent = await compressed(gzip, answer())
  expect(Object.fromEntries(sent.headers)).toMatchObject({ "content-encoding": "gzip", vary: "accept-encoding", "content-type": "application/json", "cache-control": "no-store" })
  expect(gunzipSync(await bytes(sent)).toString()).toBe("a".repeat(5000))
  for (const [request, response] of [[new Request("https://sbx.example.com"), answer()], [gzip, answer(200, 10)], [gzip, answer(404)]] as const) {
    const plain = await compressed(request, response)
    expect(plain.headers.get("content-encoding")).toBeNull()
    expect(await plain.text()).toStartWith("aaaaaaaaaa")
  }
})

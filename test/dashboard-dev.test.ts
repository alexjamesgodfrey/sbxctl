import { expect, test } from "bun:test"
import { parse } from "smol-toml"
import { googlePhoto, permitted, preview, profileEdit } from "../scripts/dashboard-dev.ts"

test("only Google profile photos may load outside the dashboard", () => {
  const picture = "https://lh3.googleusercontent.com/a/alex=s96-c"
  expect(googlePhoto(picture)).toBe(picture)
  for (const value of ["https://lh3.googleusercontent.com.example.org/a", "http://lh3.googleusercontent.com/a", "data:,x", undefined]) {
    expect(googlePhoto(value)).toBeUndefined()
  }
})

test("the development dashboard forwards only its resources", () => {
  expect(permitted("/v1/profiles/web", "PATCH")).toBe(true)
  expect(permitted("/v1/profiles/web/history", "GET")).toBe(true)
  expect(permitted("/v1/team/alex%40example.com", "DELETE")).toBe(true)
  for (const path of ["/v1/call", "/v1/run", "/v1/secret", "/v1/board", "/v1/dashboard/sandboxes"]) {
    expect(permitted(path, "POST")).toBe(false)
  }
})

test("structured settings reach profile set as one inline value", () => {
  const ports = [{ name: 'demo "app"', port: 3000 }]
  const change = profileEdit("/v1/profiles/web", { set: { "sandbox.ports": ports }, team: true })!
  expect(change.argv.slice(0, -1)).toEqual(["profile", "set", "web", "sandbox.ports", "--team", "--json", "--"])
  expect(parse("v = " + change.argv.at(-1))).toEqual({ v: ports })
  expect(() => profileEdit("/v1/profiles/web", { set: { "--help": [] } })).toThrow()
  expect(profileEdit("/v1/profiles/web", { set: { "sandbox.cpu": 4 } })).toBeUndefined()
})

test("device sign-in, same-origin checks, per-browser credentials and logout", async () => {
  const origin = "https://preview.example.com"
  let control = ""
  const calls: string[] = []
  let revoked = false
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const path = new URL(request.url).pathname
      if (path === "/v1")
        return Response.json({
          name: "sbxctl",
          version: "dev",
          profiles: ["demo"],
          signIn: { kind: "oidc", issuer: control, clientId: "sbx", scopes: ["openid"] },
        })
      if (path === "/.well-known/openid-configuration")
        return Response.json({
          issuer: control,
          jwks_uri: control + "/jwks",
          device_authorization_endpoint: control + "/device",
          token_endpoint: control + "/token",
          userinfo_endpoint: control + "/userinfo",
        })
      if (path === "/userinfo" && request.headers.get("authorization") === "Bearer private-access")
        return Response.json({ email: "alex@example.com", picture: "https://lh3.googleusercontent.com/a/alex" })
      if (path === "/device")
        return Response.json({ device_code: "private-code", user_code: "ABC", verification_uri: origin + "/verify", interval: 1 })
      if (path === "/token") return Response.json({ id_token: "private-token", access_token: "private-access" })
      if (
        request.headers.get("authorization") !== "Bearer private-token" ||
        request.headers.get("x-sbx-access-token") !== "private-access" ||
        request.headers.has("cookie")
      )
        return Response.json({}, { status: 401 })
      if (revoked) return Response.json({}, { status: 403 })
      if (path === "/v1/config")
        return Response.json({
          profiles: { demo: { sandbox: { repo: "org/main", repos: ["org/shared", "org/design"] }, git: { name: "private" } } },
        })
      calls.push(path)
      return Response.json({ person: "alex", email: "alex@example.com" })
    },
  })
  control = "http://127.0.0.1:" + server.port
  const app = await preview(control, origin)
  const send = (path: string, method = "GET", cookie = "", from = origin) =>
    app.fetch(
      new Request(origin + path, {
        method,
        headers: { host: new URL(origin).host, origin: from, "content-type": "application/json", cookie },
      }),
    )
  const cookieOf = (r: Response) => r.headers.get("set-cookie")!.split(";")[0]!
  try {
    async function locked(cookie = "") {
      for (const path of ["/", "/dashboard?range=7d"]) {
        const page = await send(path, "GET", cookie)
        const html = await page.text()
        expect(html).toContain(`OpenID Connect</strong><small>${control}</small>`)
        expect(html).not.toContain("dashboard-context")
        expect(html).not.toContain("Sandbox monitor")
        expect(html).not.toContain("alex@example.com")
        expect(page.headers.get("cache-control")).toBe("no-store")
      }
      for (const path of [
        "/app.js",
        "/repositories",
        "/marks/rex.png",
        "/map.js",
        "/settings.js",
        "/team.js",
        "/style.css",
        "/v1/dashboard/sandboxes",
        "/v1/team",
      ]) {
        expect((await send(path, "GET", cookie)).status).toBe(401)
      }
    }
    await locked()
    const start = await send("/sign-in", "POST")
    expect(await start.text()).not.toContain("private-code")
    expect(start.headers.get("set-cookie")).toContain("Secure; HttpOnly")
    await locked(cookieOf(start))
    await Bun.sleep(1050)
    const ready = await send("/poll", "POST", cookieOf(start))
    expect(await ready.json()).toEqual({ ready: true })
    const cookie = cookieOf(ready)
    const page = await send("/dashboard", "GET", cookie)
    expect(page.headers.get("cache-control")).toBe("no-store")
    const body = await page.text()
    expect(body).toContain("alex@example.com")
    expect(body).toContain("https://lh3.googleusercontent.com/a/alex")
    expect(await (await send("/repositories", "GET", cookie)).json()).toEqual({
      demo: { primary: "org/main", extra: ["org/shared", "org/design"] },
    })
    expect(body).toContain(`"issuer":"${control}"`)
    expect((await send("/map.js", "GET", cookie)).status).toBe(200)
    expect(body).not.toContain("private-token")
    expect((await send("/v1/team", "POST", cookie, "https://other.example.com")).status).toBe(403)
    expect((await send("/v1/call", "POST", cookie)).status).toBe(404)
    expect((await send("/v1/team", "GET", cookieOf(start))).status).toBe(401)
    expect((await send("/v1/team", "GET", cookie)).status).toBe(200)
    expect(calls).toEqual(["/v1/me", "/v1/me", "/v1/team"])
    await send("/sign-out", "POST", cookie)
    await locked(cookie)
    const again = await send("/sign-in", "POST")
    await Bun.sleep(1050)
    const last = await send("/poll", "POST", cookieOf(again))
    expect(last.status).toBe(200)
    revoked = true
    await locked(cookieOf(last))
  } finally {
    app.stop()
    server.stop(true)
  }
})

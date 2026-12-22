import { afterEach, describe, expect, test } from "bun:test"
import { createHash, createHmac, randomBytes } from "node:crypto"
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs"
import { createServer as createHttpServer, request as httpRequest, type ServerResponse } from "node:http"
import { connect as tcpConnect } from "node:net"
import { join } from "node:path"
import { connect as tlsConnect } from "node:tls"
import {
  adminReq,
  createTestScope,
  DAEMON_BIN,
  generateTestCa,
  GUEST_DIR,
  hasMultiLoopback,
  hasPython,
  listenHttp,
  rawHttp,
  registerSnapshotSession,
  runPyModule,
  signAdminHeaders,
  startNodeProxy,
  startRangeFakeS3,
  startSnapshotDaemon,
  startStubAgent,
  stopProc,
  waitUntil,
} from "./helpers/nitro-guest.ts"

const scope = createTestScope()
afterEach(() => scope.dispose())

describe("snapshot-daemon.py", () => {
  test.skipIf(!hasPython)(
    "admin HMAC auth, cold 503 vs 410, token isolation, scoped S3 commit + unpackedBytes, hardening, pod-watch backoff, and sharded SBXCHK2 recovery",
    async () => {
      const dir = scope.mkTmpDir("sbx-snap-daemon-")
      const hmacKey = randomBytes(32).toString("hex")
      const hmacKeyFile = join(dir, "hmac.key")
      writeFileSync(hmacKeyFile, hmacKey, { mode: 0o600 })
      const stateFile = join(dir, "sessions.enc")

      let [sawExitsHead, abortCalledCount] = [false, 0]
      let waitForPartStart: (() => void) | null = null
      const s3 = await startRangeFakeS3(scope, "test-bucket", {
        onHead: (key) => {
          if (key.startsWith("exits/")) sawExitsHead = true
          return s3.objects.has(key) ? undefined : 403
        },
        onPartPut: () => { waitForPartStart?.(); waitForPartStart = null },
        onAbort: () => { abortCalledCount += 1 },
      })
      s3.objects.set("snapshots/base-a.tar.zst", Buffer.from("base-a-data"))

      const listTimes: number[] = []
      let activeK8sPod = { name: "pod-a", uid: "uid-a" }
      const k8sSrv = await listenHttp(scope, (req, _b, res) => {
        const u = new URL(req.url ?? "/", "http://127.0.0.1")
        if (u.searchParams.get("watch") === "true" || u.searchParams.get("watch") === "1") {
          return void res.writeHead(200, { "Content-Type": "application/json" }).end(`${JSON.stringify({ type: "ERROR", object: { kind: "Status", code: 500, message: "transient" } })}\n`)
        }
        listTimes.push(Date.now())
        res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ metadata: { resourceVersion: "10" }, items: [{ metadata: { name: activeK8sPod.name, uid: activeK8sPod.uid }, status: { podIP: "127.0.0.1", phase: "Running" } }] }))
      })

      let onCommitJson: ((url: string) => Promise<number | null>) | null = null
      const s3ProxyUrl = await new Promise<string>((res) => {
        const srv = scope.trackServer(
          createHttpServer((req, clientRes) => {
            const chunks: Buffer[] = []
            req.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)))
            req.on("end", async () => {
              const body = Buffer.concat(chunks)
              if (req.method === "PUT" && req.url?.endsWith(".json") && onCommitJson) {
                const st = await onCommitJson(req.url)
                if (st !== null) return void clientRes.writeHead(st).end("injected error")
              }
              const up = httpRequest(`${s3.url}${req.url ?? "/"}`, { method: req.method, headers: req.headers, agent: false }, (upRes) => {
                clientRes.writeHead(upRes.statusCode ?? 500, upRes.headers)
                upRes.pipe(clientRes)
              })
              up.on("error", () => clientRes.writeHead(502).end())
              if (body.length > 0) up.write(body)
              up.end()
            })
          }),
        )
        srv.listen(0, "127.0.0.1", () => res(`http://127.0.0.1:${(srv.address() as { port: number }).port}`))
      })

      const sdCfg = { admin_listen: "127.0.0.1", allow_any_peer_ip: false, s3_endpoint: s3ProxyUrl, hmac_key_file: hmacKeyFile, state_file: stateFile, part_size_bytes: 1024, k8s_watch: { host: "127.0.0.1", port: k8sSrv.port, scheme: "http", node_name: "node-1", namespace: "sbx" } }
      const d1 = await startSnapshotDaemon(scope, dir, sdCfg, "sd1")

      // 1. Kubelet probes & admin HMAC checks (including NaN / Inf + stale ts)
      expect((await rawHttp({ port: d1.port, path: "/livez" })).status).toBe(200)
      expect((await rawHttp({ port: d1.port, path: "/health?probe=1" })).status).toBe(200)
      for (const headers of [undefined, signAdminHeaders("wrong", "GET", "/admin/health"), signAdminHeaders(hmacKey, "GET", "/admin/health", "", Math.floor(Date.now() / 1000) - 120)]) {
        expect((await rawHttp({ port: d1.adminPort, path: "/admin/health", headers })).status).toBe(401)
      }
      for (const badTs of ["nan", "NaN", "inf"]) {
        const sig = createHmac("sha256", hmacKey).update(`GET\n/admin/health\n${badTs}\n${createHash("sha256").update("").digest("hex")}`).digest("hex")
        expect((await rawHttp({ port: d1.adminPort, path: "/admin/health", headers: { "X-Sbx-Timestamp": badTs, "X-Sbx-Signature": sig } })).status).toBe(401)
      }

      // 2. Cold 503 vs unknown upload 410 & Session A registration (+ unpackedBytes round-trip)
      const tokA = randomBytes(32).toString("hex")
      const coldHealth = await rawHttp({ port: d1.port, path: "/health", headers: { "X-Sbx-Snapshot-Token": tokA } })
      expect(coldHealth.status).toBe(503)
      expect(coldHealth.headers["retry-after"]).toBe("1")
      expect((await rawHttp({ port: d1.port, method: "PUT", path: "/upload?id=pod-a-1&compression=gzip", headers: { "X-Sbx-Snapshot-Token": tokA }, body: "x" })).status).toBe(410)

      await registerSnapshotSession(d1.adminPort, hmacKey, {
        sessionId: "pod-a:boota", podName: "pod-a", podUid: "uid-a", podIp: "127.0.0.1", boot: "boota", bucket: "test-bucket", region: "us-west-2", token: tokA, exitId: "exit-a", ttlSeconds: 3600,
        restoreBase: { id: "base-a", dataKey: "snapshots/base-a.tar.zst", compression: "zstd", sizeBytes: 11, unpackedBytes: 5_000_000 },
        restoreDelta: { id: "delta-prev", dataKey: "snapshots/base-a.tar.zst", compression: "zstd", sizeBytes: 11, unpackedBytes: 250_000 },
        restoreDocker: { key: "snapshots/base-a.tar.zst", compression: "zstd", sizeBytes: 11, unpackedBytes: 900_000, owner: "base-a", digest: "sha256:old" },
      })
      for (const [part, expectedBytes] of [["base", 5_000_000], ["delta", 250_000], ["docker", 900_000]] as const) {
        const res = JSON.parse((await rawHttp({ port: d1.port, path: `/presign/restore?part=${part}`, headers: { "X-Sbx-Snapshot-Token": tokA } })).body.toString()) as Record<string, any>
        expect(res.unpackedBytes).toBe(expectedBytes)
        if (part === "base") expect(res.key).toBe("snapshots/base-a.tar.zst")
      }
      expect((await rawHttp({ port: d1.port, path: "/presign/restore", headers: { "X-Sbx-Snapshot-Token": "wrong-token" } })).status).toBe(403)
      expect((await rawHttp({ port: d1.port, method: "PUT", path: "/upload?id=pod-b-hijack&compression=gzip", headers: { "X-Sbx-Snapshot-Token": tokA }, body: "evil" })).status).toBe(403)

      const negCl = await new Promise<string>((res, rej) => {
        const s = tcpConnect({ host: "127.0.0.1", port: d1.port }, () => {
          s.write(`PUT /upload?id=pod-a-boota-neg&compression=gzip HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Sbx-Snapshot-Token: ${tokA}\r\nContent-Length: -1\r\nConnection: close\r\n\r\n`)
        })
        let out = ""
        s.on("data", (d) => (out += d.toString("latin1"))); s.on("end", () => res(out)); s.on("error", rej)
      })
      expect(negCl.startsWith("HTTP/1.1 400")).toBe(true)

      expect((await rawHttp({ port: d1.port, method: "PUT", path: "/upload?id=exit-a&compression=gzip", headers: { "X-Sbx-Snapshot-Token": tokA }, body: "arc-a" })).status).toBe(200)
      expect((await rawHttp({ port: d1.port, method: "POST", path: "/commit?id=exit-a&exit=1", headers: { "X-Sbx-Snapshot-Token": tokA } })).status).toBe(200)
      expect(s3.objects.has("exits/pod-a/boota.json")).toBe(true)
      expect(sawExitsHead).toBe(false)
      expect((await rawHttp({ port: d1.port, method: "PUT", path: "/upload?id=exit-a&compression=gzip", headers: { "X-Sbx-Snapshot-Token": tokA }, body: "dup" })).status).toBe(409)

      const ps = await rawHttp({ port: d1.port, method: "POST", path: "/presign/upload/init?id=pod-a-boota-s1&compression=gzip&mode=single", headers: { "X-Sbx-Snapshot-Token": tokA } })
      expect(ps.status).toBe(200)
      expect(JSON.parse(ps.body.toString()).headers).toEqual({ "If-None-Match": "*" })
      expect((await rawHttp({ port: d1.port, method: "POST", path: "/presign/upload/finish?id=pod-a-boota-s1&part=upper", headers: { "X-Sbx-Snapshot-Token": tokA, "Content-Type": "application/json" }, body: JSON.stringify({ sizeBytes: 11 }) })).status).toBe(400)
      s3.objects.set("snapshots/pod-a-boota-s1.tar.gz", Buffer.from("exact-bytes"))
      expect((await rawHttp({ port: d1.port, method: "POST", path: "/presign/upload/finish?id=pod-a-boota-s1&part=upper", headers: { "X-Sbx-Snapshot-Token": tokA, "Content-Type": "application/json" }, body: JSON.stringify({ sizeBytes: 1 }) })).status).toBe(400)
      expect((await rawHttp({ port: d1.port, method: "POST", path: "/presign/upload/finish?id=pod-a-boota-s1&part=upper", headers: { "X-Sbx-Snapshot-Token": tokA, "Content-Type": "application/json" }, body: JSON.stringify({ sizeBytes: 11 }) })).status).toBe(200)
      expect((await rawHttp({ port: d1.port, method: "PUT", path: "/upload?id=pod-a-boota-s1&part=docker&compression=gzip", headers: { "X-Sbx-Snapshot-Token": tokA }, body: "docker-data" })).status).toBe(200)
      expect((await rawHttp({ port: d1.port, method: "POST", path: "/commit?id=pod-a-boota-s1&kind=delta&docker=new&unpacked_bytes=123456&docker_unpacked_bytes=78910", headers: { "X-Sbx-Snapshot-Token": tokA } })).status).toBe(200)
      const cMan = JSON.parse(s3.objects.get("snapshots/pod-a-boota-s1.json")!.toString("utf8")) as Record<string, any>
      expect(cMan.unpackedBytes).toBe(123456)
      expect(cMan.dockerUnpackedBytes).toBe(78910)
      expect(cMan.base.unpackedBytes).toBe(5_000_000)

      // CompleteMultipartUpload 412 -> 409 & in-flight abort -> 409
      s3.completeStatus = 412
      expect((await rawHttp({ port: d1.port, method: "PUT", path: "/upload?id=pod-a-boota-mp&compression=gzip", headers: { "X-Sbx-Snapshot-Token": tokA }, body: Buffer.alloc(2048, 0x61) })).status).toBe(200)
      expect((await rawHttp({ port: d1.port, method: "POST", path: "/commit?id=pod-a-boota-mp", headers: { "X-Sbx-Snapshot-Token": tokA } })).status).toBe(409)
      expect(s3.lastCompleteHeaders["if-none-match"]).toBe("*")
      s3.completeStatus = 200

      const prevAborts = abortCalledCount
      const partDone = new Promise<void>((res) => { waitForPartStart = res })
      const reqAbort = httpRequest({ host: "127.0.0.1", port: d1.port, method: "PUT", path: "/upload?id=pod-a-boota-ab&compression=gzip", headers: { "X-Sbx-Snapshot-Token": tokA, "Transfer-Encoding": "chunked" } }, () => {})
      const abortPutStatus = new Promise<number>((res, rej) => { reqAbort.on("response", (r) => { r.resume(); r.on("end", () => res(r.statusCode ?? 0)) }); reqAbort.on("error", rej) })
      reqAbort.write(Buffer.alloc(2048, 0x62))
      await partDone
      expect((await rawHttp({ port: d1.port, method: "POST", path: "/abort?id=pod-a-boota-ab", headers: { "X-Sbx-Snapshot-Token": tokA } })).status).toBe(200)
      reqAbort.end()
      expect(await abortPutStatus).toBe(409)
      expect(abortCalledCount).toBeGreaterThan(prevAborts)

      // Unpresigned localFlushedKeys -> 400; concurrent /commit -> 409 without dropping pending
      expect((await rawHttp({ port: d1.port, method: "POST", path: "/commit?id=pod-a-boota-unpresigned", headers: { "X-Sbx-Snapshot-Token": tokA, "Content-Type": "application/json" }, body: JSON.stringify({ localFlushedKeys: ["snapshots/pod-a-boota-unpresigned.tar.gz"] }) })).status).toBe(400)
      expect((await rawHttp({ port: d1.port, method: "PUT", path: "/upload?id=pod-a-boota-conc&compression=gzip", headers: { "X-Sbx-Snapshot-Token": tokA }, body: "conc-data" })).status).toBe(200)
      let commitEntered!: () => void
      let releaseCommit!: (status: number | null) => void
      const commitStarted = new Promise<void>((r) => { commitEntered = r })
      onCommitJson = () => new Promise<number | null>((r) => { releaseCommit = r; commitEntered() })
      const c1Promise = rawHttp({ port: d1.port, method: "POST", path: "/commit?id=pod-a-boota-conc", headers: { "X-Sbx-Snapshot-Token": tokA } })
      await commitStarted
      expect((await rawHttp({ port: d1.port, method: "POST", path: "/commit?id=pod-a-boota-conc", headers: { "X-Sbx-Snapshot-Token": tokA } })).status).toBe(409)
      releaseCommit(403)
      onCommitJson = null
      expect((await c1Promise).status).toBeGreaterThanOrEqual(500)
      expect((await rawHttp({ port: d1.port, method: "POST", path: "/commit?id=pod-a-boota-conc", headers: { "X-Sbx-Snapshot-Token": tokA } })).status).toBe(200)
      expect(s3.objects.has("snapshots/pod-a-boota-conc.json")).toBe(true)

      // 3. Sharded SBXCHK2 checkpoint recovery across restart + K8s watch backoff + DELETE 410
      expect(statSync(stateFile).mode & 0o777).toBe(0o600)
      expect(readFileSync(stateFile).includes(Buffer.from(tokA))).toBe(false)
      await registerSnapshotSession(d1.adminPort, hmacKey, { sessionId: "pod-short:bs", podName: "pod-short", podUid: "uid-short", podIp: "127.0.0.4", boot: "bs", bucket: "test-bucket", region: "us-west-2", token: randomBytes(16).toString("hex"), ttlSeconds: 1 })
      await Bun.sleep(1150)
      await waitUntil(() => listTimes.length >= 3, 3000, 50)

      await stopProc(d1.proc)
      const d2 = await startSnapshotDaemon(scope, dir, sdCfg, "sd2")
      expect((await rawHttp({ port: d2.port, path: "/presign/restore", headers: { "X-Sbx-Snapshot-Token": tokA } })).status).toBe(200)
      expect(JSON.parse((await adminReq(d2.adminPort, hmacKey, "GET", "/admin/health")).body.toString()).sessions).toBe(1)

      activeK8sPod = { name: "pod-c", uid: "uid-c" }
      const tokC = randomBytes(32).toString("hex")
      await registerSnapshotSession(d2.adminPort, hmacKey, { sessionId: "pod-c:bootc", podName: "pod-c", podUid: "uid-c", podIp: "127.0.0.1", boot: "bootc", bucket: "test-bucket", region: "us-west-2", token: tokC, ttlSeconds: 3600 })
      expect((await rawHttp({ port: d2.port, path: "/health", headers: { "X-Sbx-Snapshot-Token": tokA } })).status).toBe(403)
      expect((await rawHttp({ port: d2.port, path: "/health", headers: { "X-Sbx-Snapshot-Token": tokC } })).status).toBe(200)
      expect((await adminReq(d2.adminPort, hmacKey, "DELETE", "/admin/sessions/pod-c%3Abootc")).status).toBe(200)
      expect((await rawHttp({ port: d2.port, path: "/presign/restore", headers: { "X-Sbx-Snapshot-Token": tokC } })).status).toBe(410)

      // Transient exits/ write failure after manifest commit remains retryable via /commit?exit=1
      activeK8sPod = { name: "pod-exit", uid: "uid-exit" }
      const tokExitRetry = randomBytes(32).toString("hex")
      await registerSnapshotSession(d2.adminPort, hmacKey, {
        sessionId: "pod-exit:be", podName: "pod-exit", podUid: "uid-exit", podIp: "127.0.0.1", boot: "be", bucket: "test-bucket", region: "us-west-2", token: tokExitRetry, exitId: "exit-retry-be", ttlSeconds: 3600,
      })
      expect((await rawHttp({ port: d2.port, method: "PUT", path: "/upload?id=exit-retry-be&compression=gzip", headers: { "X-Sbx-Snapshot-Token": tokExitRetry }, body: "arc-retry" })).status).toBe(200)
      const jsonPutUrls: string[] = []
      onCommitJson = async (url) => {
        jsonPutUrls.push(url)
        return url.includes("exits/pod-exit/be.json") ? 503 : null
      }
      expect((await rawHttp({ port: d2.port, method: "POST", path: "/commit?id=exit-retry-be&exit=1", headers: { "X-Sbx-Snapshot-Token": tokExitRetry } })).status).toBe(502)
      expect(s3.objects.has("snapshots/exit-retry-be.json")).toBe(true)
      expect(s3.objects.has("exits/pod-exit/be.json")).toBe(false)
      onCommitJson = async (url) => {
        jsonPutUrls.push(url)
        return null
      }
      expect((await rawHttp({ port: d2.port, method: "POST", path: "/commit?id=exit-retry-be&exit=1", headers: { "X-Sbx-Snapshot-Token": tokExitRetry } })).status).toBe(200)
      onCommitJson = null
      expect(s3.objects.has("exits/pod-exit/be.json")).toBe(true)
      expect(jsonPutUrls.filter((u) => u.includes("snapshots/exit-retry-be.json"))).toHaveLength(1)
    },
  )

  test.skipIf(!hasPython)(
    "sbx_daemon_lib & snapshot-daemon unit tests: AES-GCM/SBXCHK2 sharding, S3 412 idempotency, drain, terminating blob-cache IP watch & shutdown timeout cap",
    async () => {
      const workDir = scope.mkTmpDir("sbx-daemon-unit-")
      const [keyFile, hmacFile] = [join(workDir, "cache.key"), join(workDir, "hmac.key")]
      writeFileSync(keyFile, "test-cache-key"); writeFileSync(hmacFile, "test-hmac-key")
      const r = await runPyModule(
        `import http.client, http.server, importlib.util, json, os, sys, threading, time, urllib.parse
from concurrent.futures import ThreadPoolExecutor
def load_mod(n, p):
    s = importlib.util.spec_from_file_location(n, p); m = importlib.util.module_from_spec(s); sys.modules[n] = m; s.loader.exec_module(m); return m
lib = load_mod("sbx_daemon_lib", os.path.join(sys.argv[1], "sbx_daemon_lib.py"))
sd = load_mod("snapshot_daemon", os.path.join(sys.argv[1], "snapshot-daemon.py"))

assert lib._HAS_LIBCRYPTO_GCM is True
key = b"super-secret-master-key"
for payload in (b"", b"hello\\x00world", os.urandom(512 * 1024 + 17)):
    blob = lib.encrypt_checkpoint(key, payload)
    assert blob.startswith(lib.CHECKPOINT_MAGIC_V2) and lib.decrypt_checkpoint(key, blob) == payload
    for idx in (0, 8, 20, len(blob) - 1):
        t = bytearray(blob); t[idx] ^= 0x01
        try: lib.decrypt_checkpoint(key, bytes(t)); raise AssertionError("accepted tampered")
        except ValueError: pass

state_file = os.path.join(sys.argv[2], "snap.enc")
cfg = {"bucket": "test-bucket", "region": "us-west-2", "state_file": state_file, "allow_any_peer_ip": False}
d1 = sd.DaemonState(cfg, sd.CredentialProvider("us-west-2"), key)
d1.upsert_session("pod-a:b1", {"podName": "pod-a", "podIp": "10.0.0.1", "boot": "b1", "token": "tok-a-" + "a" * 32})
shard_a = lib.checkpoint_item_path(state_file, "session", "pod-a:b1")
st_before = os.stat(shard_a); assert (st_before.st_mode & 0o777) == 0o600
d1.upsert_session("pod-b:b1", {"podName": "pod-b", "podIp": "10.0.0.2", "boot": "b1", "token": "tok-b-" + "b" * 32})
d1.upsert_session("pod-c:b1", {"podName": "pod-c", "podIp": "10.0.0.3", "boot": "b1", "token": "tok-c-" + "c" * 32})
st_after = os.stat(shard_a); assert st_after.st_ino == st_before.st_ino and st_after.st_mtime_ns == st_before.st_mtime_ns

race_sid = "pod-race:b1"; d1.upsert_session(race_sid, {"podName": "pod-race", "podIp": "10.0.0.9", "boot": "b1", "token": "tok-r0-" + "r" * 32})
orig_w = lib.write_checkpoint_atomic; entered, proceed = threading.Event(), threading.Event()
def slow_w(p, mk, payload, **kw):
    if p == lib.checkpoint_item_path(state_file, "session", race_sid) and not entered.is_set(): entered.set(); proceed.wait(timeout=3.0)
    return orig_w(p, mk, payload, **kw)
lib.write_checkpoint_atomic = slow_w
try:
    t1 = threading.Thread(target=lambda: d1.upsert_session(race_sid, {"podName": "pod-race", "podIp": "10.0.0.9", "boot": "b1", "token": "tok-r1-" + "r" * 32}))
    t2 = threading.Thread(target=lambda: d1.delete_session(race_sid))
    t1.start(); assert entered.wait(timeout=2.0); t2.start(); time.sleep(0.05); proceed.set(); t1.join(timeout=3.0); t2.join(timeout=3.0)
finally: lib.write_checkpoint_atomic = orig_w
assert race_sid not in d1.sessions_by_id and not os.path.exists(lib.checkpoint_item_path(state_file, "session", race_sid))

assert sd._resolve_cache_url("http://127.0.0.1:8081/") == "http://127.0.0.1:8081"
assert sd._resolve_cache_url("https://sbx-cache.sbx:8443/") == "https://sbx-cache.sbx:8443"
d1.cache_url, d1._local_blob_cache_ip = "http://172.20.99.5:8081", "10.0.99.22"
assert d1._internal_cache_base_url() == "http://10.0.99.22:8081"
d1._local_blob_cache_ip = "2001:db8::1"
assert d1._internal_cache_base_url() == "http://[2001:db8::1]:8081"

# S3 412 idempotency + drain_pending_uploads
calls = []
class FakeResp:
    def __init__(self, st, body=b""): self.status, self.body, self.headers, self.will_close = st, body, {}, True
    def read(self): return self.body
class FakeConn:
    def __init__(self, p): self.p, self.m = p, None
    def request(self, m, t, body=None, headers=None): self.m = m; calls.append(m)
    def getresponse(self):
        if self.m == "PUT":
            self.p.attempts += 1
            if self.p.attempts == 1: raise http.client.RemoteDisconnected("dropped")
            return FakeResp(412, b"PreconditionFailed")
        return FakeResp(200, self.p.get_body)
    def close(self): pass
class FakeS3(sd.S3Client):
    def __init__(self, b): super().__init__("bucket", "us-west-2", sd.CredentialProvider("us-west-2"), endpoint="http://127.0.0.1:1"); self.get_body, self.attempts = b, 0
    def _get_conn(self, timeout): return FakeConn(self), False
    def _drop_conn(self): pass
FakeS3(b"exact-bytes").put_object("k", b"exact-bytes", "application/zstd", if_none_match=True); assert calls == ["PUT", "PUT", "GET"]
try: FakeS3(b"different").put_object("k", b"exact-bytes", "application/zstd", if_none_match=True); raise AssertionError("expected conflict")
except sd.S3ConflictError: pass
ds = sd.DaemonState.__new__(sd.DaemonState); ds.lock = threading.Lock(); ds._pending_flushes = {"kq": {"key": "kq", "nextRetryAt": time.time() + 999}}; ds._flush_futures = {}; ds._flush_pool = ThreadPoolExecutor(max_workers=1); flushed = []
def fake_run(pk):
    flushed.append(pk)
    with ds.lock: ds._pending_flushes.pop(pk, None); ds._flush_futures.pop(pk, None)
ds._run_s3_writeback = fake_run; assert ds.drain_pending_uploads(timeout=5.0) == 0 and flushed == ["kq"]

# PR #98 staged writebacks, safe unpin guard, if-none-match 412 dedup, and 30d TTL
assert sd.MAX_TTL_SECONDS == 30 * 86_400
ds._commit_lock = threading.Lock(); ds._shutting_down = False
ds._flush_futures = {}; ds._pending_flushes = {"k-staged": {"key": "k-staged", "staged": True, "nextRetryAt": 0.0}}
ds._flush_pool = ThreadPoolExecutor(max_workers=1)
assert ds.requeue_stalled_writebacks() == 0
assert ds.is_writeback_pending("k-staged")
assert not sd.DaemonState.safe_unpin_cache_blob(ds, "k-staged")
ds._pending_flushes["k-staged"].pop("staged", None)
unpinned_412 = []
ds2 = sd.DaemonState.__new__(sd.DaemonState); ds2.lock = threading.Lock()
ds2._pending_flushes = {"k-412": {"key": "k-412", "bucket": "b", "region": "us-west-2", "sizeBytes": 5}}
ds2._flush_futures = {}; ds2._ckpt_locks_guard = threading.Lock(); ds2._ckpt_locks = {}; ds2.state_file = None
class StubS3412:
    def head_object(self, key): return 5
ds2.get_s3 = lambda b, r: StubS3412()
ds2._flush_blob_once = lambda item: (_ for _ in ()).throw(sd.S3ConflictError(409, "exists"))
ds2.unpin_cache_blob = lambda key, kind="pending_s3": (unpinned_412.append((key, kind)), True)[1]
ds2._run_s3_writeback("k-412")
assert unpinned_412 == [("k-412", "pending_s3")] and "k-412" not in ds2._pending_flushes

# PR #98 follow-up: object_exists skips HEAD 403 refresh & CredentialProvider enforces force_cooldown
fetches = [0]
class CooldownCreds(sd.CredentialProvider):
    def _fetch(self):
        fetches[0] += 1
        return f"ak{fetches[0]}", f"sk{fetches[0]}", f"tok{fetches[0]}", time.time() + 3600.0
cc = CooldownCreds("us-west-2")
assert cc.get_versioned()[3] == 1 and fetches[0] == 1
assert cc.get_versioned(force_refresh=True, force_cooldown=60.0)[3] == 1 and fetches[0] == 1
assert cc.get_versioned(force_refresh=True, force_cooldown=0.0)[3] == 2 and fetches[0] == 2
head_calls = []
class Head403Conn:
    def request(self, m, t, body=None, headers=None): head_calls.append((m, t, headers.get("X-Amz-Security-Token")))
    def getresponse(self): return FakeResp(403, b"")
    def close(self): pass
class Head403S3(sd.S3Client):
    def __init__(self, creds): super().__init__("bucket", "us-west-2", creds, endpoint="http://127.0.0.1:1")
    def _get_conn(self, timeout): return Head403Conn(), False
    def _drop_conn(self): pass
hs3 = Head403S3(cc)
assert hs3.object_exists("snapshots/missing.json") is False
assert len(head_calls) == 1 and fetches[0] == 2
try: hs3.head_object("snapshots/missing.json"); raise AssertionError("expected 403")
except sd.S3Error as e: assert e.status == 403
assert len(head_calls) == 2 and fetches[0] == 2
cc._last_fetch = time.monotonic() - 120.0
try: hs3.head_object("snapshots/missing.json"); raise AssertionError("expected 403")
except sd.S3Error as e: assert e.status == 403
assert len(head_calls) == 4 and fetches[0] == 3

# Terminating local blob-cache Pod watch & shutdown drain timeout cap
class CacheH(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_HEAD(self): self.send_response(200); self.send_header("Content-Length", "12"); self.send_header("X-Sbx-Pinned", "pending_s3"); self.end_headers()
    def do_DELETE(self): self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"{}")
cache_srv = lib.ReusableThreadingHTTPServer(("127.0.0.1", 0), CacheH); threading.Thread(target=cache_srv.serve_forever, daemon=True).start()
k8s_paths, watch_gate = [], threading.Event()
class K8sH(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        k8s_paths.append(self.path); qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        if qs.get("watch") == ["true"]:
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
            self.wfile.write((json.dumps({"type": "MODIFIED", "object": {"metadata": {"name": "bc-node1", "namespace": "sbx-system", "resourceVersion": "2", "deletionTimestamp": "2026-12-09T00:00:00Z"}, "spec": {"nodeName": "node-1"}, "status": {"podIP": "127.0.0.1", "phase": "Running", "containerStatuses": [{"ready": False}]}}}) + "\\n").encode()); self.wfile.flush()
            watch_gate.wait(timeout=2.0); return
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(json.dumps({"metadata": {"resourceVersion": "1"}, "items": [{"metadata": {"name": "bc-node1", "namespace": "sbx-system", "resourceVersion": "1"}, "spec": {"nodeName": "node-1"}, "status": {"podIP": "127.0.0.1", "phase": "Running", "containerStatuses": [{"ready": True}]}}]}).encode())
k8s_srv = lib.ReusableThreadingHTTPServer(("127.0.0.1", 0), K8sH); threading.Thread(target=k8s_srv.serve_forever, daemon=True).start()
stop_ev = threading.Event()
try:
    wcfg = {"region": "us-west-2", "node_name": "node-1", "hmac_key_file": sys.argv[4], "cache_key_file": sys.argv[3], "cache_url": f"http://198.51.100.10:{cache_srv.server_address[1]}", "k8s_watch": {"scheme": "http", "host": "127.0.0.1", "port": k8s_srv.server_address[1], "node_name": "node-1", "namespace": "sbx", "blob_cache_namespace": "sbx-system"}}
    dw = sd.DaemonState(wcfg, sd.CredentialProvider("us-west-2"), lib.load_secret_key(wcfg, "hmac_key", "hmac_key_file"))
    sd.start_k8s_pod_watch(dw, stop_ev, wcfg); dl = time.monotonic() + 3.0
    while time.monotonic() < dl and dw._local_blob_cache_ip != "127.0.0.1": time.sleep(0.02)
    assert any("sbx-system/pods" in p and "labelSelector=sbxctl.dev%2Frole%3Dblob-cache" in p for p in k8s_paths)
    assert dw._local_blob_cache_ip == "127.0.0.1" and dw.sign_cache_url("PUT:pending_s3", "snapshots/s1.tar.zst").startswith(f"http://198.51.100.10:{cache_srv.server_address[1]}/blobs/")
    assert dw.head_cache_blob("snapshots/s1.tar.zst", timeout=2.0) == (True, 12, "pending_s3")
    dw.update_local_blob_cache_pod("DELETED", {"metadata": {"name": "bc-node1"}, "status": {"phase": "Succeeded"}})
    assert dw._internal_cache_base_url() == f"http://198.51.100.10:{cache_srv.server_address[1]}"
    obs = {}
    class TimedDaemon(sd.DaemonState):
        def wait_active_commits(self, timeout=30.0): obs["c"] = timeout; time.sleep(0.18); return 0
        def drain_pending_uploads(self, timeout=110.0): obs["d"] = timeout; return 0
    sd.DaemonState = TimedDaemon
    cp, rp = os.path.join(sys.argv[2], "c.json"), os.path.join(sys.argv[2], "r.json")
    json.dump({"listen": "127.0.0.1", "port": 0, "admin_listen": "127.0.0.1", "admin_port": 0, "hmac_key_file": sys.argv[4], "region": "us-west-2", "drain_timeout_seconds": 0.4, "ready_file": rp}, open(cp, "w"))
    threading.Thread(target=lambda: ([time.sleep(0.01) for _ in range(100) if not os.path.exists(rp)], os.kill(os.getpid(), 15)), daemon=True).start()
    sd.run_daemon(cp); assert 0.3 <= obs["c"] <= 0.41 and obs["d"] <= 0.25, obs
finally: watch_gate.set(); stop_ev.set(); k8s_srv.shutdown(); cache_srv.shutdown()`,
        { args: [GUEST_DIR, workDir, keyFile, hmacFile], env: { AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE", AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" } },
      )
      expect(r.status, r.stderr).toBe(0)
    },
  )
})

describe("Rust sbx-node-daemon node-proxy", () => {
  test.skipIf(!DAEMON_BIN)(
    "Edge AWS SigV4 (static & OIDC STS), Edge GitHub (the maker's only), Egress MITM, K8s eviction, pre-TLS/fronting/smuggling hardening & sharded v2 checkpoint",
    async () => {
      const dir = scope.mkTmpDir("sbx-np-e2e-")
      const [hmacKey, agentKey] = [randomBytes(32).toString("hex"), randomBytes(32).toString("hex")]
      const [hmacKeyFile, agentKeyFile, stateFile, oidcFile, caDir] = [join(dir, "hmac.key"), join(dir, "agent.key"), join(dir, "node-proxy.enc"), join(dir, "oidc.jwt"), join(dir, "ca-work")]
      writeFileSync(hmacKeyFile, hmacKey, { mode: 0o600 })
      writeFileSync(agentKeyFile, agentKey, { mode: 0o600 })
      writeFileSync(oidcFile, "projected-oidc-jwt-token-xyz", { mode: 0o600 })

      const [caA, caB, egressCa] = [generateTestCa(dir, "profile-a"), generateTestCa(dir, "profile-b"), generateTestCa(dir, "cluster-egress")]
      const upstream = await listenHttp(scope, (req, body, res) => {
        res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ method: req.method, url: req.url, headers: req.headers, body: body.toString("utf8") }))
      })
      let [stsCalls, lastStsBody] = [0, ""]
      const sts = await listenHttp(scope, (_req, body, res) => {
        stsCalls += 1; lastStsBody = body.toString("utf8")
        res.writeHead(200, { "Content-Type": "text/xml" }).end(`<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIA_STS_ROLE_B_KEY1</AccessKeyId><SecretAccessKey>sts-secret-b</SecretAccessKey><SessionToken>sts-tok-b</SessionToken><Expiration>${new Date(Date.now() + 3600_000).toISOString()}</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`)
      })

      let emitPodEvent: ((ev: object) => void) | null = null
      const watchResps: ServerResponse[] = []
      const k8sSrv = await listenHttp(scope, (req, _b, res) => {
        const u = req.url ?? ""
        if (u.includes("watch=true") || u.includes("watch=1")) {
          res.writeHead(200, { "Content-Type": "application/json" })
          watchResps.push(res)
          emitPodEvent = (ev) => { for (const w of watchResps) if (!w.writableEnded) w.write(`${JSON.stringify(ev)}\n`) }
          return
        }
        res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ metadata: { resourceVersion: "10" }, items: [] }))
      })
      scope.add(() => { for (const w of watchResps) try { w.end() } catch {} })

      type NpPorts = { edgePort: number; egressPort: number; adminPort: number; gatewayPort: number; bootId: string }
      const baseCfg = {
        hmac_key_file: hmacKeyFile, agent_hmac_key_file: agentKeyFile, ca_dir: caDir, egress_ca_cert_file: egressCa.certPath, egress_ca_key_file: egressCa.keyPath,
        identity_token_file: oidcFile, sts_endpoint: `http://127.0.0.1:${sts.port}/`, state_file: stateFile,
        upstream_overrides: Object.fromEntries(["s3.us-west-2.amazonaws.com", "bedrock-runtime.us-west-2.amazonaws.com", "api.github.com", "api.openai.com", "api.anthropic.com"].map((h) => [h, { host: "127.0.0.1", port: upstream.port, tls: false }])),
      }
      const p1 = await startNodeProxy<NpPorts>(scope, dir, { ...baseCfg, k8s_watch: { scheme: "http", host: "127.0.0.1", port: k8sSrv.port, namespace: "sbx", node_name: "node-1", token: "sa" } }, "np1")

      const tlsReq = (port: number, ca: string, servername: string, path: string, headers: Record<string, string>, method = "GET", body?: string) =>
        rawHttp({ port, tls: true, ca, servername, method, path, headers: { Host: servername, ...headers }, body })

      // 1. Pre-TLS drop & loopback Gateway block (403)
      await expect(new Promise<void>((res, rej) => { const s = tlsConnect({ host: "127.0.0.1", port: p1.edgePort, servername: "s3.us-west-2.amazonaws.com", rejectUnauthorized: false }, () => { s.destroy(); res() }); s.once("error", rej) })).rejects.toThrow()
      expect((await rawHttp({ port: p1.gatewayPort, path: "/pods/127.0.0.1/v1/health", headers: signAdminHeaders(agentKey, "GET", "/pods/127.0.0.1/v1/health") })).status).toBe(403)

      // 2. Session A: staticKeys, deny bedrock, GitHub (the maker's), Egress openai, fronting 421, smuggling 400
      const sigHeader = (akid: string) => `AWS4-HMAC-SHA256 Credential=${akid}/20261208/us-west-2/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=${"a".repeat(64)}`
      expect((await adminReq(p1.adminPort, hmacKey, "PUT", "/admin/sessions/sess-a", {
        podName: "pod-a", podUid: "uid-a", podIp: "127.0.0.1", sandbox: "sandbox-a", ttlSeconds: 3600,
        edge: { owner: "alice", caCertPem: caA.certPem, caKeyPem: caA.keyPem, intercept: ["amazonaws.com", "github.com"], aws: { region: "us-west-2", placeholderAkid: "AKIASBXAAAAAAAAAAAAA", deny: ["bedrock"], staticKeys: { accessKeyId: "AKIA_REAL_A", secretAccessKey: "secret_a", sessionToken: "tok_a" } }, github: { domains: ["github.com", "api.github.com"], people: { alice: { token: "gho_alice", login: "alice-gh" } } } },
        egress: { routes: { "api.openai.com": [["Authorization", "Bearer sk-secret-a"]] } },
      })).status).toBe(200)

      const awsHdr = (akid: string) => ({ "X-Amz-Date": "20261208T210000Z", "X-Amz-Content-Sha256": "UNSIGNED-PAYLOAD", Authorization: sigHeader(akid) })
      const edgeA = await tlsReq(p1.edgePort, caA.certPem, "s3.us-west-2.amazonaws.com", "/bucket/key", awsHdr("AKIASBXAAAAAAAAAAAAA"))
      expect(edgeA.status).toBe(200)
      expect(JSON.parse(edgeA.body.toString()).headers.authorization).toContain("Credential=AKIA_REAL_A/")
      expect(readdirSync(join(caDir, "leaves"))).toEqual([])

      await expect(tlsReq(p1.edgePort, caB.certPem, "s3.us-west-2.amazonaws.com", "/k", {})).rejects.toThrow()
      const wrongAkid = await tlsReq(p1.edgePort, caA.certPem, "s3.us-west-2.amazonaws.com", "/bucket/key", awsHdr("AKIASBXBBBBBBBBBBBBB"))
      expect(wrongAkid.status).toBe(403)
      expect(wrongAkid.body.toString()).toContain("InvalidClientTokenId")

      const bedrockRes = await tlsReq(p1.edgePort, caA.certPem, "bedrock-runtime.us-west-2.amazonaws.com", "/model/test/invoke", { Authorization: sigHeader("AKIASBXAAAAAAAAAAAAA") }, "POST", "{}")
      expect(bedrockRes.status).toBe(403)
      expect(bedrockRes.body.toString()).toContain("SbxEdgeServiceOff")

      expect((await tlsReq(p1.edgePort, caA.certPem, "s3.us-west-2.amazonaws.com", "/u", { Host: "api.github.com" })).status).toBe(421)
      const smuggle = await new Promise<string>((res, rej) => {
        const s = tlsConnect({ host: "127.0.0.1", port: p1.edgePort, ca: caA.certPem, servername: "s3.us-west-2.amazonaws.com" }, () => s.write("GET /b HTTP/1.1\r\nHost: s3.us-west-2.amazonaws.com\r\nHost: evil.com\r\nContent-Length: 0\r\n\r\n"))
        let out = ""
        s.on("data", (d) => (out += d.toString("latin1"))); s.on("end", () => res(out)); s.on("error", rej)
      })
      expect(smuggle.startsWith("HTTP/1.1 400")).toBe(true)

      // The maker's placeholder gets their token; a visitor's gets none, and is told why. There is
      // no way to add someone to a session: a sandbox acts as its maker only.
      const ghOk = await tlsReq(p1.edgePort, caA.certPem, "api.github.com", "/user", { Authorization: "Bearer sbx-gh-alice" })
      expect(ghOk.status).toBe(200)
      expect(JSON.parse(ghOk.body.toString()).headers.authorization).toBe("Bearer gho_alice")
      const ghBob = await tlsReq(p1.edgePort, caA.certPem, "api.github.com", "/user", { Authorization: "Bearer sbx-gh-bob" })
      expect(ghBob.status).toBe(403)
      expect(ghBob.body.toString()).toContain("use a sandbox of your own")
      expect((await adminReq(p1.adminPort, hmacKey, "PATCH", "/admin/sessions/sess-a/people/bob", { token: "gho_bob_dynamic", login: "bob-gh" })).status).toBe(404)

      const egOk = await tlsReq(p1.egressPort, egressCa.certPem, "api.openai.com", "/v1/r", { Authorization: "Bearer spoof" })
      expect(egOk.status).toBe(200)
      expect(JSON.parse(egOk.body.toString()).headers.authorization).toBe("Bearer sk-secret-a")
      await expect(tlsReq(p1.egressPort, egressCa.certPem, "api.anthropic.com", "/v1/m", {})).rejects.toThrow()
      expect((await tlsReq(p1.egressPort, egressCa.certPem, "api.openai.com", "/v1/m", { Host: "api.anthropic.com" })).status).toBe(421)

      // 3. IP reuse with Session B (OIDC STS) + K8s watch eviction + sharded v2 checkpoint across restart
      expect((await adminReq(p1.adminPort, hmacKey, "PUT", "/admin/sessions/sess-b", {
        podName: "pod-b", podUid: "uid-b", podIp: "127.0.0.1", sandbox: "sandbox-b", ttlSeconds: 3600,
        edge: { caCertPem: caB.certPem, caKeyPem: caB.keyPem, intercept: ["amazonaws.com"], aws: { region: "us-west-2", roleArn: "arn:aws:iam::111122223333:role/sbx-b", placeholderAkid: "AKIASBXBBBBBBBBBBBBB" } },
        egress: { routes: { "api.anthropic.com": [["x-api-key", "ant-secret-b"]] } },
      })).status).toBe(200)
      const edgeB = await tlsReq(p1.edgePort, caB.certPem, "s3.us-west-2.amazonaws.com", "/bucket-b/obj", awsHdr("AKIASBXBBBBBBBBBBBBB"))
      expect(edgeB.status).toBe(200)
      expect(JSON.parse(edgeB.body.toString()).headers.authorization).toContain("Credential=ASIA_STS_ROLE_B_KEY1/")
      expect(stsCalls).toBe(1)
      expect(lastStsBody).toContain("WebIdentityToken=projected-oidc-jwt-token-xyz")

      expect((await adminReq(p1.adminPort, hmacKey, "POST", "/admin/sessions/bulk", {
        replace: true, sessions: [{ sessionId: "s1:b1", podName: "pod-watch-1", podUid: "uid-1", podIp: "127.0.0.5", ttlSeconds: 3600 }, { sessionId: "s2:b2", podName: "pod-watch-2", podUid: "uid-2", podIp: "127.0.0.6", ttlSeconds: 3600 }],
      })).status).toBe(200)
      await waitUntil(() => emitPodEvent !== null, 3000)
      emitPodEvent!({ type: "DELETED", object: { metadata: { name: "pod-watch-1", uid: "uid-1" }, status: { podIP: "127.0.0.5", phase: "Running" } } })
      emitPodEvent!({ type: "MODIFIED", object: { metadata: { name: "pod-watch-2", uid: "uid-2-NEW" }, status: { podIP: "127.0.0.6", phase: "Running" } } })
      await waitUntil(async () => JSON.parse((await adminReq(p1.adminPort, hmacKey, "GET", "/admin/health")).body.toString()).sessions === 0, 3000, 25)

      await adminReq(p1.adminPort, hmacKey, "PUT", "/admin/sessions/sess-keep", { podName: "pod-b", podUid: "uid-b", podIp: "127.0.0.1", sandbox: "sandbox-b", ttlSeconds: 3600, egress: { routes: { "api.anthropic.com": [["x-api-key", "ant-secret-keep"]] } } })
      await stopProc(p1.child)

      const p2 = await startNodeProxy<NpPorts>(scope, dir, baseCfg, "np2")
      expect(JSON.parse((await adminReq(p2.adminPort, hmacKey, "GET", "/admin/health")).body.toString()).sessions).toBe(1)
      const eg2 = await tlsReq(p2.egressPort, egressCa.certPem, "api.anthropic.com", "/v1/m", {})
      expect(eg2.status).toBe(200)
      expect(JSON.parse(eg2.body.toString()).headers["x-api-key"]).toBe("ant-secret-keep")
      await stopProc(p2.child)

      writeFileSync(stateFile, Buffer.from("SBXCHK2\x00" + "x".repeat(80)), { mode: 0o600 })
      const p3 = await startNodeProxy<NpPorts>(scope, dir, baseCfg, "np3")
      expect(JSON.parse((await adminReq(p3.adminPort, hmacKey, "GET", "/admin/health")).body.toString()).sessions).toBe(0)
    },
  )

  test.skipIf(!DAEMON_BIN)(
    ":8082 Agent Gateway enforces public IP block, certSha256 pinning, /v1/claim-session + sharded v2 checkpoint + AgentConnPool reuse + 409/autoStart:false, and WS /v1/tunnel",
    async () => {
      const dir = scope.mkTmpDir("sbx-np-gw-")
      const [adminKey, agentKey, podToken] = [randomBytes(32).toString("hex"), randomBytes(32).toString("hex"), randomBytes(32).toString("hex")]
      const [adminFile, agentFile, stateFile] = [join(dir, "admin.key"), join(dir, "agent.key"), join(dir, "gw-state.enc")]
      writeFileSync(adminFile, adminKey, { mode: 0o600 }); writeFileSync(agentFile, agentKey, { mode: 0o600 })

      const stub = await startStubAgent(scope, dir, podToken)
      const pInfo = await startNodeProxy<{ gatewayPort: number; adminPort: number }>(scope, dir, { hmac_key_file: adminFile, agent_hmac_key_file: agentFile, state_file: stateFile, allow_loopback_target: true, gateway_target_port: stub.port, gateway_target_tls: true }, "gw")
      const gwReq = (method: string, path: string, bodyObj?: object, opts: { certSha256?: string; withAdmin?: boolean } = {}) => {
        const body = bodyObj !== undefined ? JSON.stringify(bodyObj) : ""
        const tsSec = Math.floor(Date.now() / 1000)
        return rawHttp({
          port: pInfo.gatewayPort, method, path, body,
          headers: {
            ...(body ? { "Content-Type": "application/json" } : {}),
            "X-Sbx-Agent-Auth": `Bearer ${podToken}`,
            "X-Sbx-Agent-Cert-Sha256": opts.certSha256 ?? stub.certSha256,
            ...signAdminHeaders(agentKey, method, path, body, tsSec),
            ...(opts.withAdmin ? { "X-Sbx-Admin-Signature": signAdminHeaders(adminKey, method, path, body, tsSec)["X-Sbx-Signature"]! } : {}),
          },
        })
      }

      expect((await rawHttp({ port: pInfo.gatewayPort, path: "/pods/1.1.1.1/v1/health", headers: signAdminHeaders(agentKey, "GET", "/pods/1.1.1.1/v1/health") })).status).toBe(403)
      expect((await gwReq("GET", "/pods/127.0.0.1/v1/health", undefined, { certSha256: "0".repeat(64) })).status).toBe(502)
      const okPin = await gwReq("GET", "/pods/127.0.0.1/v1/health")
      expect(okPin.status).toBe(200)
      expect(okPin.headers["x-sbx-agent-cert-sha256"]).toBe(stub.certSha256)
      expect(JSON.parse(okPin.body.toString()).certSha256).toBe(stub.certSha256)

      const beforeClaimConns = stub.acceptedConns
      const csPath = "/pods/127.0.0.1/v1/claim-session?stream=1"
      const sessionId = "gw-pod-b1"
      const csRes = await gwReq("POST", csPath, { claim: { diskMode: "ephemeral", command: ["sleep", "infinity"] }, sessionId, session: { podName: "gw-pod", podUid: "uid-gw-1", podIp: "127.0.0.1", ttlSeconds: 300 }, autoStart: true }, { withAdmin: true })
      expect(csRes.status).toBe(200)
      expect(csRes.headers["x-sbx-session-registered"]).toBe("1")
      expect(csRes.headers["x-sbx-agent-started"]).toBe("1")
      expect(csRes.headers["x-sbx-agent-cert-sha256"]).toBe(stub.certSha256)
      expect(csRes.body.toString("utf8")).toContain("S:ready")
      expect(stub.startCalls).toBe(1)

      const sidHash = createHash("sha256").update(sessionId).digest("hex")
      expect(existsSync(stateFile)).toBe(true)
      expect(existsSync(join(`${stateFile}.d`, "sessions", `${sidHash}.enc`))).toBe(true)
      expect(JSON.parse((await adminReq(pInfo.adminPort, adminKey, "GET", "/admin/health")).body.toString()).sessions).toBe(1)

      const execRes = await gwReq("POST", "/pods/127.0.0.1/v1/exec", { cmd: ["echo", "post-claim-exec"], inSandbox: false })
      expect(execRes.status).toBe(200)
      const frames = execRes.body.toString("utf8").trim().split("\n").map((l) => JSON.parse(l) as { t: string; d?: string })
      expect(Buffer.from(frames.find((x) => x.t === "o")?.d ?? "", "base64").toString("utf8")).toBe("post-claim-exec\n")
      expect(stub.acceptedConns - beforeClaimConns).toBeLessThanOrEqual(1)

      const nsRes = await gwReq("POST", csPath, { claim: { diskMode: "ephemeral" }, autoStart: false })
      expect(nsRes.status).toBe(200)
      expect(nsRes.headers["x-sbx-session-registered"]).toBe("0")
      expect(nsRes.headers["x-sbx-agent-started"]).toBe("0")
      expect(stub.startCalls).toBe(1)

      stub.claimConflict = true
      const cRes = await gwReq("POST", csPath, { claim: { diskMode: "ephemeral" }, sessionId: "gw-conflict-never", session: { podName: "gw-c", podUid: "uid-c", podIp: "127.0.0.1", ttlSeconds: 300 }, autoStart: true }, { withAdmin: true })
      expect(cRes.status).toBe(409)
      expect(JSON.parse((await adminReq(pInfo.adminPort, adminKey, "GET", "/admin/health")).body.toString()).sessions).toBe(1)

      const tunPath = "/pods/127.0.0.1/v1/tunnel?port=9000"
      const echoed = await new Promise<string>((resolve, reject) => {
        const ws = new WebSocket(`ws://127.0.0.1:${pInfo.gatewayPort}${tunPath}`, {
          headers: { "X-Sbx-Agent-Auth": `Bearer ${podToken}`, "X-Sbx-Agent-Cert-Sha256": stub.certSha256, ...signAdminHeaders(agentKey, "GET", tunPath) },
        } as unknown as string[])
        ws.binaryType = "arraybuffer"
        ws.onopen = () => ws.send(Buffer.from("hello-tunnel"))
        ws.onmessage = (ev) => { resolve(Buffer.from(ev.data as ArrayBuffer).toString("utf8")); ws.close() }
        ws.onerror = () => reject(new Error("ws tunnel failed"))
      })
      expect(echoed).toBe("hello-tunnel")
    },
  )

  test.skipIf(!hasMultiLoopback || !DAEMON_BIN)(
    "multi-loopback simultaneous tenant isolation (127.0.0.2 vs 127.0.0.3) across Edge and Egress",
    async () => {
      const dir = scope.mkTmpDir("sbx-np-multi-")
      const [hmacKey, agentKey] = [randomBytes(32).toString("hex"), randomBytes(32).toString("hex")]
      const [hmacFile, agentFile] = [join(dir, "hmac.key"), join(dir, "agent.key")]
      writeFileSync(hmacFile, hmacKey, { mode: 0o600 }); writeFileSync(agentFile, agentKey, { mode: 0o600 })
      const [caA, caB] = [generateTestCa(dir, "multi-a"), generateTestCa(dir, "multi-b")]
      const upstream = await listenHttp(scope, (req, _b, res) => res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ auth: req.headers.authorization })))
      const pInfo = await startNodeProxy<{ edgePort: number; adminPort: number }>(scope, dir, { hmac_key_file: hmacFile, agent_hmac_key_file: agentFile, ca_dir: join(dir, "ca"), upstream_overrides: { "api.github.com": { host: "127.0.0.1", port: upstream.port, tls: false } } })
      await adminReq(pInfo.adminPort, hmacKey, "PUT", "/admin/sessions/a", { podName: "pod-a", podUid: "uid-a", podIp: "127.0.0.2", ttlSeconds: 3600, edge: { owner: "alice", caCertPem: caA.certPem, caKeyPem: caA.keyPem, intercept: ["github.com"], github: { domains: ["api.github.com"], people: { alice: { token: "gho_a", login: "a" } } } } })
      await adminReq(pInfo.adminPort, hmacKey, "PUT", "/admin/sessions/b", { podName: "pod-b", podUid: "uid-b", podIp: "127.0.0.3", ttlSeconds: 3600, edge: { caCertPem: caB.certPem, caKeyPem: caB.keyPem, intercept: ["github.com"], github: { domains: ["api.github.com"], people: {} } } })
      expect((await rawHttp({ port: pInfo.edgePort, localAddress: "127.0.0.2", tls: true, ca: caA.certPem, servername: "api.github.com", path: "/u", headers: { Host: "api.github.com", Authorization: "Bearer sbx-gh-alice" } })).status).toBe(200)
      expect((await rawHttp({ port: pInfo.edgePort, localAddress: "127.0.0.3", tls: true, ca: caB.certPem, servername: "api.github.com", path: "/u", headers: { Host: "api.github.com", Authorization: "Bearer sbx-gh-alice" } })).status).toBe(403)
    },
  )
  test.skipIf(!DAEMON_BIN)(
    "Edge token exchange (RFC 8693): the maker's token only, 403 for anyone else's placeholder, 403 with the service's reason, the sandbox's header thrown away, resource and basicUser",
    async () => {
      const dir = scope.mkTmpDir("sbx-np-exchange-")
      const [hmacKey, agentKey] = [randomBytes(32).toString("hex"), randomBytes(32).toString("hex")]
      const [hmacFile, agentFile] = [join(dir, "hmac.key"), join(dir, "agent.key")]
      writeFileSync(hmacFile, hmacKey, { mode: 0o600 }); writeFileSync(agentFile, agentKey, { mode: 0o600 })
      const ca = generateTestCa(dir, "exchange")
      const jwt = (claims: object) => `${Buffer.from('{"alg":"none"}').toString("base64url")}.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.sig`
      const placeholder = (person: string) => `${Buffer.from('{"alg":"none"}').toString("base64url")}.${Buffer.from(JSON.stringify({ sbx_person: person })).toString("base64url")}.placeholder`
      // The control plane's identity route and the service's token endpoint.
      const asked: string[] = []
      let exchanged = 0
      const resources: string[] = []
      const auth = await listenHttp(scope, (req, body, res) => {
        const text = body.toString("utf8")
        if (req.url === "/v1/sandbox/identity-token") {
          const owner = JSON.parse(Buffer.from(String(req.headers.authorization).split(" ")[1]!.split(".")[1]!, "base64url").toString()).owner
          asked.push(`${owner} ${JSON.parse(text).audience}`)
          return res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ token: `id-${owner}`, expires_in: 300 }))
        }
        const subject = new URLSearchParams(text).get("subject_token")
        if (new URLSearchParams(text).get("grant_type") !== "urn:ietf:params:oauth:grant-type:token-exchange") return res.writeHead(400).end("{}")
        if (req.url === "/token-deny") return res.writeHead(400, { "Content-Type": "application/json" }).end(JSON.stringify({ error: "invalid_grant", error_description: "no delegation covers this subject" }))
        // The svc exchange's (the gh one, which asks for resource github, is counted apart).
        const resource = new URLSearchParams(text).get("resource")
        if (resource === null) exchanged += 1
        else resources.push(resource)
        res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ access_token: `svc-${subject}`, expires_in: 900, token_type: "Bearer" }))
      })
      const upstream = await listenHttp(scope, (req, _b, res) => res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ auth: req.headers.authorization })))
      const p = await startNodeProxy<{ edgePort: number; adminPort: number }>(scope, dir, { hmac_key_file: hmacFile, agent_hmac_key_file: agentFile, ca_dir: join(dir, "ca"), upstream_overrides: { "api.svc.test": { host: "127.0.0.1", port: upstream.port, tls: false }, "api.deny.test": { host: "127.0.0.1", port: upstream.port, tls: false }, "api.gh.test": { host: "127.0.0.1", port: upstream.port, tls: false } } })
      const base = `http://127.0.0.1:${auth.port}`
      expect((await adminReq(p.adminPort, hmacKey, "PUT", "/admin/sessions/x", {
        podName: "pod-x", podUid: "uid-x", podIp: "127.0.0.1", ttlSeconds: 3600,
        edge: { caCertPem: ca.certPem, caKeyPem: ca.keyPem, intercept: ["amazonaws.com"], exchange: {
          exchanges: [
            { id: "svc", domains: ["svc.test"], tokenEndpoint: `${base}/token`, audience: "https://svc.test", header: "Authorization", format: "Bearer {token}" },
            // A service that won't give the maker a token.
            { id: "deny", domains: ["deny.test"], tokenEndpoint: `${base}/token-deny`, audience: "https://deny.test", header: "Authorization", format: "Bearer {token}" },
            // GitHub from an identity broker: resource, and the placeholder's form kept.
            { id: "gh", domains: ["gh.test"], tokenEndpoint: `${base}/token`, audience: "https://broker.test", header: "Authorization", format: "Bearer {token}", resource: "github", basicUser: "x-access-token" },
          ],
          identityUrl: `${base}/v1/sandbox/identity-token`, token: jwt({ owner: "ada", use: "edge" }),
        } },
      })).status).toBe(200)
      // It says what its exchanges can do (sbxctl hands a broker exchange only to one that does),
      // and refuses a field of an exchange it doesn't know rather than drop it.
      expect(JSON.parse((await adminReq(p.adminPort, hmacKey, "GET", "/admin/health")).body.toString()).features).toEqual(expect.arrayContaining(["exchange.resource", "exchange.basicUser", "exchange.strict"]))
      const unknown = await adminReq(p.adminPort, hmacKey, "PUT", "/admin/sessions/y", {
        podName: "pod-y", podUid: "uid-y", podIp: "127.0.0.9", ttlSeconds: 60,
        edge: { caCertPem: ca.certPem, caKeyPem: ca.keyPem, intercept: [], exchange: { exchanges: [{ id: "z", domains: ["z.test"], tokenEndpoint: `${base}/token`, audience: "z", someday: true }], identityUrl: `${base}/v1/sandbox/identity-token`, token: jwt({ owner: "ada", use: "edge" }) } },
      })
      expect(unknown.status).toBe(400)
      expect(unknown.body.toString()).toContain("someday")
      const call = (authorization: string) => rawHttp({ port: p.edgePort, tls: true, ca: ca.certPem, servername: "api.svc.test", path: "/v1/me", headers: { Host: "api.svc.test", Authorization: authorization } })
      const maker = await call("Bearer whatever-the-sandbox-had")
      expect(maker.status).toBe(200)
      expect(JSON.parse(maker.body.toString()).auth).toBe("Bearer svc-id-ada")
      expect(asked.filter((one) => one.endsWith("svc.test"))).toEqual(["ada https://svc.test"])
      expect((await call(`Bearer ${placeholder("ada")}`)).status).toBe(200)
      expect(exchanged).toBe(1)
      const bo = await call(`Bearer ${placeholder("bo")}`)
      expect(bo.status).toBe(403)
      expect(bo.body.toString()).toContain("no svc token for bo here")
      expect(bo.body.toString()).toContain("use a sandbox of your own")
      expect(asked.every((one) => one.startsWith("ada "))).toBe(true)
      expect((await adminReq(p.adminPort, hmacKey, "PATCH", "/admin/sessions/x/people/bo", { edgeToken: jwt({ owner: "bo", use: "edge" }) })).status).toBe(404)
      // A service that won't give the maker a token: 403 with its reason (the person's to act on).
      const cy = await rawHttp({ port: p.edgePort, tls: true, ca: ca.certPem, servername: "api.deny.test", path: "/v1/me", headers: { Host: "api.deny.test", Authorization: "Bearer x" } })
      expect(cy.status).toBe(403)
      expect(cy.body.toString()).toContain("no deny token for this sandbox")
      expect(cy.body.toString()).toContain("invalid_grant no delegation covers this subject")
      const gh = (authorization: string) => rawHttp({ port: p.edgePort, tls: true, ca: ca.certPem, servername: "api.gh.test", path: "/user", headers: { Host: "api.gh.test", Authorization: authorization } })
      const viaGh = await gh("token sbx-gh-ada")
      expect(viaGh.status).toBe(200)
      expect(JSON.parse(viaGh.body.toString()).auth).toBe("token svc-id-ada")
      // Warmed when the session came, and cached since.
      expect(resources).toEqual(["github"])
      const viaGit = await gh(`Basic ${Buffer.from("x-access-token:sbx-gh-ada").toString("base64")}`)
      expect(JSON.parse(viaGit.body.toString()).auth).toBe(`Basic ${Buffer.from("x-access-token:svc-id-ada").toString("base64")}`)
      // No placeholder: as it was.
      expect(JSON.parse((await gh("token ghs_its_own")).body.toString()).auth).toBe("token ghs_its_own")
      expect((await gh("token sbx-gh-bo")).status).toBe(403)
    },
  )
})

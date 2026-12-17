/**
 * The edge CA: the sidecar mints certificates for intercepted hosts with it.
 *
 * The CA is name-constrained to the intercepted domains, so even a leaked key can only
 * impersonate those hosts. The private key is stored only as a provider secret used by sidecars.
 *
 * Node's crypto makes the key but cannot build the certificate, so `openssl` signs it. Only what
 * both OpenSSL and LibreSSL (macOS's /usr/bin/openssl) accept is used: `req` for a signing
 * request, then `ca -selfsign`, the one command in both that takes a start date.
 */
import { generateKeyPairSync, randomBytes } from "node:crypto"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { run } from "../../core/host.ts"

export interface EdgeCa {
  /** The CA's private key: EC P-256, PKCS#8 PEM. */
  readonly key: string
  /** The self-signed CA certificate, PEM. */
  readonly certificate: string
}

const DAY_MS = 86_400_000
const LABEL = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
const DOMAIN_RE = new RegExp(`^(?=.{1,253}$)${LABEL}(\\.${LABEL})+$`)

/** The domains as the name constraint lists them. Refuses what would not constrain the CA. */
export const constrainedDomains = (domains: ReadonlyArray<string>): string[] => {
  const names = [...new Set(domains.map((d) => d.trim().toLowerCase().replace(/^\.+|\.+$/g, "")))]
  if (!names.length) throw new Error("the edge CA must be limited to at least one domain")
  for (const name of names) {
    if (!DOMAIN_RE.test(name)) throw new Error(`"${name}" is not a domain the edge CA can be limited to (expected e.g. amazonaws.com)`)
  }
  return names
}

/** A value in an openssl config file, taken literally: no `$` expansion, no `#` comment. */
const literal = (value: string) => {
  if (/[\0-\x1f]/.test(value)) throw new Error(`can't use ${JSON.stringify(value)} in an openssl config file`)
  return `"${value.replace(/["\\]/g, "\\$&")}"`
}

/** A date as openssl takes it. RFC 5280: two-digit years through 2049, four digits from 2050. */
const asn1Time = (date: Date) => {
  const digits = date.toISOString().replace(/[-:T]/g, "").slice(0, 14)
  return `${date.getUTCFullYear() < 2050 ? digits.slice(2) : digits}Z`
}

const config = (dir: string, domains: ReadonlyArray<string>) => `[ca]
default_ca = edge

[edge]
database = ${literal(join(dir, "index.txt"))}
new_certs_dir = ${literal(dir)}
serial = ${literal(join(dir, "serial"))}
default_md = sha256
policy = subject
unique_subject = no
email_in_dn = no

[subject]
commonName = supplied

[req]
distinguished_name = name
prompt = no
string_mask = utf8only

[name]
CN = sbx edge CA

[extensions]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
nameConstraints = critical, ${domains.map((d) => `permitted;DNS:${d}`).join(", ")}
subjectKeyIdentifier = hash
`

/**
 * A new CA that may only sign for `domains` and their subdomains: valid for ten years from
 * yesterday (clocks differ), and able to sign leaf certificates only (path length 0).
 */
export const generateCa = async (domains: ReadonlyArray<string>, options: { readonly openssl?: string; readonly now?: Date } = {}): Promise<EdgeCa> => {
  const permitted = constrainedDomains(domains)
  const openssl = options.openssl ?? "openssl"
  const now = (options.now ?? new Date()).getTime()
  const { privateKey: key } = generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  })
  // A positive 159-bit serial number, as hex for `openssl ca`.
  const serial = randomBytes(20)
  serial[0] = (serial[0]! & 0x7f) || 1

  // openssl reads the key from a file: one only this user can read, in a directory of its own
  // (mkdtemp makes it 0700) that is removed whatever happens.
  const dir = mkdtempSync(join(tmpdir(), "sbx-ca-"))
  const file = (name: string) => join(dir, name)
  try {
    writeFileSync(file("key.pem"), key, { mode: 0o600 })
    writeFileSync(file("openssl.cnf"), config(dir, permitted))
    writeFileSync(file("index.txt"), "")
    writeFileSync(file("serial"), `${serial.toString("hex").toUpperCase()}\n`)
    const step = async (what: string, args: ReadonlyArray<string>) => {
      const out = await run(openssl, args, { timeoutMs: 60_000 })
      if (out.code === -1) throw new Error(`creating the edge CA needs openssl: ${out.stderr.trim().replace(/\s+/g, " ").slice(-200)}`)
      if (out.code !== 0) throw new Error(`openssl could not make the edge CA's ${what}: ${out.stderr.trim().replace(/\s+/g, " ").slice(-300)}`)
    }
    await step("signing request", ["req", "-new", "-sha256", "-config", file("openssl.cnf"), "-key", file("key.pem"), "-out", file("request.pem")])
    await step("certificate", [
      "ca", "-batch", "-selfsign", "-notext", "-config", file("openssl.cnf"), "-extensions", "extensions",
      "-keyfile", file("key.pem"), "-in", file("request.pem"), "-out", file("certificate.pem"),
      "-startdate", asn1Time(new Date(now - DAY_MS)), "-enddate", asn1Time(new Date(now + 3650 * DAY_MS)),
    ])
    const certificate = readFileSync(file("certificate.pem"), "utf8").trim()
    if (!certificate.startsWith("-----BEGIN CERTIFICATE-----") || !certificate.endsWith("-----END CERTIFICATE-----")) {
      throw new Error("openssl did not write the edge CA's certificate")
    }
    return { key, certificate: `${certificate}\n` }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

interface Tlv {
  readonly tag: number
  readonly body: Buffer
}

/** The DER values one after the other in `data`. */
const tlvs = (data: Buffer): Tlv[] => {
  const found: Tlv[] = []
  let at = 0
  while (at < data.length) {
    const tag = data[at++]!
    let length = data[at++]!
    if (length & 0x80) {
      const bytes = length & 0x7f
      if (bytes < 1 || bytes > 4) throw new Error("not DER")
      length = 0
      for (let i = 0; i < bytes; i++) length = length * 256 + data[at++]!
    }
    if (at + length > data.length) throw new Error("not DER")
    found.push({ tag, body: data.subarray(at, at + length) })
    at += length
  }
  return found
}

const NAME_CONSTRAINTS = Buffer.from([0x55, 0x1d, 0x1e]) // 2.5.29.30

/**
 * The DNS names a CA certificate may sign for (its name constraints' permitted dNSNames), or null
 * when it has no such constraint and may sign for any. Read from the certificate itself, so a CA
 * made before a plugin added domains to the edge shows as one that doesn't cover them.
 */
export const permittedDomains = (pem: string): string[] | null => {
  const der = Buffer.from(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64")
  const [certificate] = tlvs(der)
  const [tbs] = tlvs(certificate!.body)
  const extensions = tlvs(tbs!.body).find((one) => one.tag === 0xa3)
  if (!extensions) return null
  for (const extension of tlvs(tlvs(extensions.body)[0]!.body)) {
    const parts = tlvs(extension.body)
    if (parts[0]?.tag !== 0x06 || !parts[0].body.equals(NAME_CONSTRAINTS)) continue
    const value = parts.find((one) => one.tag === 0x04)!
    const permitted = tlvs(tlvs(value.body)[0]!.body).find((one) => one.tag === 0xa0)
    if (!permitted) return null
    // Each GeneralSubtree's base; a dNSName is [2] IA5String.
    return tlvs(permitted.body).flatMap((subtree) => tlvs(subtree.body).filter((name) => name.tag === 0x82).map((name) => name.body.toString("ascii").toLowerCase().replace(/^\.+/, "")))
  }
  return null
}

/** The domains of `domains` that a CA permitting `permitted` can't sign for. */
export const uncovered = (permitted: ReadonlyArray<string> | null, domains: ReadonlyArray<string>): string[] => {
  if (permitted === null) return []
  return [...new Set(domains.map((d) => d.trim().toLowerCase().replace(/^\.+|\.+$/g, "")))].filter((d) => !permitted.some((p) => d === p || d.endsWith(`.${p}`)))
}

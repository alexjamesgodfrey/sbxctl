/**
 * Shared pure-TypeScript X.509 v3 self-signed EC P-256 CA generator & OpenSSL subject-hash helper.
 * Used by both `src/providers/nitro/aws.ts` (per-sandbox egress CA) and `infra/nitro/alchemy.run.ts`.
 */
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto"

export interface CaPair {
  readonly caKey: string
  readonly caCert: string
  /** OpenSSL `-subject_hash` (8 lowercase hex chars) so `launch.sh` skips `python3` + `openssl`. */
  readonly caHash: string
}

const derLen = (len: number): Buffer => {
  if (len < 0x80) return Buffer.from([len])
  const bytes: number[] = []
  let n = len
  while (n > 0) {
    bytes.unshift(n & 0xff)
    n >>= 8
  }
  return Buffer.from([0x80 | bytes.length, ...bytes])
}

const derTag = (tag: number, content: Buffer): Buffer => Buffer.concat([Buffer.from([tag]), derLen(content.length), content])
const derSeq = (...items: Buffer[]) => derTag(0x30, Buffer.concat(items))
const derSet = (...items: Buffer[]) => derTag(0x31, Buffer.concat(items))
const derInt = (bytes: Buffer): Buffer => {
  let i = 0
  while (i < bytes.length - 1 && bytes[i] === 0 && (bytes[i + 1]! & 0x80) === 0) i++
  const sliced = bytes.subarray(i)
  return derTag(0x02, sliced[0]! & 0x80 ? Buffer.concat([Buffer.from([0]), sliced]) : sliced)
}
const derOid = (oid: string): Buffer => {
  const parts = oid.split(".").map(Number)
  const out = [parts[0]! * 40 + parts[1]!]
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i]!
    const enc = [v & 0x7f]
    while (v >= 0x80) {
      v >>= 7
      enc.unshift((v & 0x7f) | 0x80)
    }
    out.push(...enc)
  }
  return derTag(0x06, Buffer.from(out))
}
const derBitString = (bytes: Buffer, unusedBits = 0) => derTag(0x03, Buffer.concat([Buffer.from([unusedBits]), bytes]))
const derOctet = (bytes: Buffer) => derTag(0x04, bytes)
const derUtf8 = (value: string) => derTag(0x0c, Buffer.from(value, "utf8"))
const derTime = (d: Date): Buffer => {
  const pad = (n: number) => String(n).padStart(2, "0")
  const y = d.getUTCFullYear()
  const rest = `${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`
  return y >= 1950 && y < 2050 ? derTag(0x17, Buffer.from(`${pad(y % 100)}${rest}`, "ascii")) : derTag(0x18, Buffer.from(`${y}${rest}`, "ascii"))
}
const derExt = (oid: string, critical: boolean, value: Buffer) =>
  derSeq(derOid(oid), ...(critical ? [derTag(0x01, Buffer.from([0xff]))] : []), derOctet(value))

/**
 * Compute OpenSSL `x509 -noout -subject_hash` for a single-CN (`/CN=<commonName>`) subject,
 * matching OpenSSL's `asn1_string_canon` (ASCII-only `[A-Z]` lowercase + ASCII whitespace collapse).
 */
export const x509SubjectHash = (commonName: string): string => {
  const canonical = commonName
    .replace(/^[ \t\r\n\f\v]+|[ \t\r\n\f\v]+$/g, "")
    .replace(/[ \t\r\n\f\v]+/g, " ")
    .replace(/[A-Z]/g, (ch) => String.fromCharCode(ch.charCodeAt(0) + 32))
  const rdn = derSet(derSeq(derOid("2.5.4.3"), derUtf8(canonical)))
  return createHash("sha1").update(rdn).digest().readUInt32LE(0).toString(16).padStart(8, "0")
}

/** Generate an EC P-256 CA key + self-signed X.509 v3 certificate in-process via `node:crypto`. */
export const generateSelfSignedCa = (
  commonName = "sbx-nitro egress proxy",
  opts?: { readonly validityDays?: number },
): CaPair => {
  const validityDays = opts?.validityDays ?? 30
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  const spki = publicKey.export({ type: "spki", format: "der" }) as Buffer
  // Last 65 bytes of prime256v1 SPKI are the uncompressed EC point (0x04 || X || Y).
  const ski = createHash("sha1").update(spki.subarray(spki.length - 65)).digest()

  const serial = randomBytes(16)
  serial[0] = (serial[0]! & 0x7f) | 0x01
  const algId = derSeq(derOid("1.2.840.10045.4.3.2")) // ecdsa-with-SHA256
  const subject = derSeq(derSet(derSeq(derOid("2.5.4.3"), derUtf8(commonName))))
  const now = Date.now()
  const validity = derSeq(derTime(new Date(now - 60_000)), derTime(new Date(now + validityDays * 86_400_000)))
  const extensions = derTag(
    0xa3,
    derSeq(
      derExt("2.5.29.19", true, derSeq(derTag(0x01, Buffer.from([0xff])), derInt(Buffer.from([0])))), // basicConstraints=critical,CA:TRUE,pathlen:0
      derExt("2.5.29.15", true, derBitString(Buffer.from([0x04]), 2)), // keyUsage=critical,keyCertSign
      derExt("2.5.29.14", false, derOctet(ski)), // subjectKeyIdentifier=hash
      derExt("2.5.29.35", false, derSeq(derTag(0x80, ski))), // authorityKeyIdentifier=keyid:always
    ),
  )

  const tbs = derSeq(derTag(0xa0, derInt(Buffer.from([2]))), derInt(serial), algId, subject, validity, subject, spki, extensions)
  const signature = sign("sha256", tbs, privateKey)
  const certDer = derSeq(tbs, algId, derBitString(signature, 0))
  const pemBody = certDer.toString("base64").match(/.{1,64}/g)!.join("\n")
  return {
    caKey: privateKey.export({ type: "pkcs8", format: "pem" }) as string,
    caCert: `-----BEGIN CERTIFICATE-----\n${pemBody}\n-----END CERTIFICATE-----\n`,
    caHash: x509SubjectHash(commonName),
  }
}

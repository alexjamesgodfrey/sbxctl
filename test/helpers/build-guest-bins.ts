/** Builds the Nitro guest's binaries where the tests look for them, unless they are there (CI: guest-bins.yml, test.yml). */
import { ensureNodeDaemonBin, ensureSbxNfsBin } from "./daemon-bin.ts"

console.log(ensureNodeDaemonBin() ?? "no sbx-node-daemon: cargo is not installed")
console.log(ensureSbxNfsBin() ?? "no sbx-nfs: cargo is not installed")

import type { LoopbackSuite } from "../lib/types.ts"
import { cowRollbackSuite } from "./cow-rollback.ts"
import { lazyLoadingSuite } from "./lazy-loading.ts"
import { peak50Suite } from "./peak50.ts"
import { storageCacheSuite } from "./storage-cache.ts"
import { zeroEksSuite } from "./zero-eks.ts"

export const LOOPBACK_SUITES: ReadonlyArray<LoopbackSuite> = [
  zeroEksSuite,
  storageCacheSuite,
  peak50Suite,
  cowRollbackSuite,
  lazyLoadingSuite,
]

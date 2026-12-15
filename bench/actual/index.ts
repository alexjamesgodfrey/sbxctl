import { burstSuite } from "./burst.ts"
import type { ActualSuite } from "./harness.ts"
import { integrationSuite } from "./integration.ts"
import { lifecycleSuite } from "./lifecycle.ts"
import { snapshotRestoreSuite } from "./snapshot-restore.ts"

export const ACTUAL_SUITES: ReadonlyArray<ActualSuite> = [
  lifecycleSuite,
  burstSuite,
  snapshotRestoreSuite,
  integrationSuite,
]

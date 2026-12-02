/** AWS through the re-signing edge sidecar. */
import type { WorkspacePlugin } from "../../core/plugin.ts"

export interface AwsOptions {
  /** An IAM role that trusts the provider's sidecar identity (`sbx aws-setup`). No stored keys. */
  readonly roleArn?: string
  /** Without a role: the provider secret holding static keys (`sbx secret aws`). */
  readonly secret?: string
  readonly region?: string
  /** Domains whose requests go through the edge. */
  readonly intercept?: ReadonlyArray<string>
  /** The provider secret holding the edge CA's key and certificate (`sbx init`). */
  readonly caSecret?: string
  /** Memory for the edge sidecar, in MiB. */
  readonly memoryMiB?: number
}

export const aws = (_options: AwsOptions = {}): WorkspacePlugin => ({ id: "aws", kind: "credential" })

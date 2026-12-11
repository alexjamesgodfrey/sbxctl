/// <reference path="./assets.d.ts" />
/**
 * sbxctl's public API: what a `sbxctl.config.ts` and a plugin package import.
 *
 *   import { defineConfig, modal, tailscale, github, claude, t3 } from "sbxctl"
 */
export { defineConfig, type ConfigInput, type ProfileInput } from "./core/config.ts"
export { fileStep, orderedSteps } from "./core/image.ts"
export { definePlugin } from "./core/plugin.ts"
export type * from "./core/plugin.ts"
export { SandboxProvider, SbxError, NameInUse, type CreateRequest, type ExitSnapshot, type ProviderDefinition, type ProviderInstance, type SandboxProviderShape } from "./core/provider.ts"
export { modal, type ModalOptions } from "./providers/modal/index.ts"
export { dockerLocal, type DockerOptions } from "./providers/docker/index.ts"
export { exe, type ExeOptions } from "./providers/exe/index.ts"
export { describeSecret, forgetSecret, secretFields, type SecretProvider, type SecretRef } from "./core/secrets.ts"
export { awsSecrets, type AwsSecretsOptions } from "./secrets/aws.ts"
export { gcpSecrets, type GcpSecretsOptions } from "./secrets/gcp.ts"
export type { Entry, KnowledgeStore, SessionSource } from "./core/knowledge.ts"
export { gcsStore, type GcsStoreOptions } from "./knowledge/gcs.ts"
export { localStore, type LocalStoreOptions } from "./knowledge/local.ts"
export { modalVolumeStore, type ModalVolumeStoreOptions } from "./knowledge/modal.ts"
export { s3Store, type S3StoreOptions } from "./knowledge/s3.ts"
export { knowledgeSessions, sqlSessions, sessionStores, type SessionStore } from "./sessions/stores.ts"
export { person as knowledgePerson } from "./knowledge/person.ts"
export { onePassword, type OnePasswordOptions } from "./secrets/onepassword.ts"
export { stateStore, type StateProvider, type StateStore } from "./core/state-provider.ts"
export { awsState, type AwsStateOptions } from "./state/aws.ts"
export { cloudflareState, type CloudflareStateOptions } from "./state/cloudflare.ts"
export { fileState, type FileStateOptions } from "./state/file.ts"
export { gcpState, type GcpStateOptions } from "./state/gcp.ts"
export { cronJob, type CronJob, type CronProvider, type CronStatus } from "./core/cron-provider.ts"
export { personOf, type AuthProvider, type Identity, type SignIn } from "./core/auth.ts"
export { oidc, type OidcOptions } from "./auth/oidc.ts"
export type { Control } from "./control/provider.ts"
export type { PersonInfo } from "./core/served.ts"
export { modalCron, type ModalCronOptions } from "./cron/modal.ts"
export { nitro, type NitroOptions } from "./providers/nitro/index.ts"
export { extractOsc7501, formatOsc7501, parseOsc7501, summarizeAgentSessions, type AgentSessionStatus, type AgentStatusSummary, type PspKind, type PspRecord, type PspState } from "./guest/psp.ts"
export { openTelemetryStore, type AgentSessionRow, type HardwareMetrics, type TelemetryLatest, type TelemetrySample, type TelemetryStore } from "./control/telemetry-db.ts"
export {
  openSessionSearchStore,
  type SessionGetResult,
  type SessionListResult,
  type SessionRecord,
  type SessionSearchHit,
  type SessionSearchResult,
  type SessionSearchStore,
} from "./sessions/sql.ts"
export * from "./plugins/index.ts"

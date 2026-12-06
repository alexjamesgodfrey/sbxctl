/// <reference path="./assets.d.ts" />
/**
 * sbxctl's public API: what a `sbxctl.config.ts` and a plugin package import.
 *
 *   import { defineConfig, modal, tailscale, github, claude, t3 } from "sbxctl"
 */
export { defineConfig, type ConfigInput, type ProfileInput } from "./core/config.ts"
export { BASE_IMAGE, fileStep, orderedSteps } from "./core/image.ts"
export { definePlugin } from "./core/plugin.ts"
export type * from "./core/plugin.ts"
export { SandboxProvider, SbxError, NameInUse, type CreateRequest, type ExitSnapshot, type ProviderDefinition, type ProviderInstance, type SandboxProviderShape } from "./core/provider.ts"
export { modal, type ModalOptions } from "./providers/modal/index.ts"
export { dockerLocal, type DockerOptions } from "./providers/docker/index.ts"
export { exe, type ExeOptions } from "./providers/exe/index.ts"
export { describeSecret, forgetSecret, secretFields, type SecretProvider, type SecretRef } from "./core/secrets.ts"
export { awsSecrets, type AwsSecretsOptions } from "./secrets/aws.ts"
export { onePassword, type OnePasswordOptions } from "./secrets/onepassword.ts"
export { stateStore, type StateProvider, type StateStore } from "./core/state-provider.ts"
export { awsState, type AwsStateOptions } from "./state/aws.ts"
export { cloudflareState, type CloudflareStateOptions } from "./state/cloudflare.ts"
export { fileState, type FileStateOptions } from "./state/file.ts"
export { nitro, type NitroOptions } from "./providers/nitro/index.ts"
export * from "./plugins/index.ts"

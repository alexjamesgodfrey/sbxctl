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
export {
  nitro,
  type NitroBackend,
  type NitroEc2Options,
  type NitroEcsOptions,
  type NitroEksOptions,
  type NitroImageBuilder,
  type NitroIsolation,
  type NitroOptions,
} from "./providers/nitro/index.ts"
export * from "./plugins/index.ts"

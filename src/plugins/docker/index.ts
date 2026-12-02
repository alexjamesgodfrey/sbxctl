/**
 * Docker inside the workspace: Docker Engine with the buildx and compose plugins. dockerd starts
 * on every boot; before a sleep the running containers and dockerd stop cleanly, and on wake
 * those containers start again. A workspace whose snapshot predates the plugin installs Docker on
 * its next boot. Needs a real kernel, so it asks the provider for the VM runtime.
 */
import { fileStep } from "../../core/image.ts"
import type { WorkspacePlugin } from "../../core/plugin.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import dockerSh from "./guest/docker.sh" with { type: "text" }
import stop from "./guest/stop.sh" with { type: "text" }

export const docker = (): WorkspacePlugin => ({
  id: "docker",
  kind: "feature",
  requires: ["runtime.vm"],
  image: () => [fileStep("docker", 62, [{ path: "/opt/sbx/docker.sh", content: dockerSh, mode: "755" }], ["RUN bash /opt/sbx/docker.sh install"])],
  sandbox: () => ({ runtime: "vm" }),
  guest: () => ({
    files: [{ path: "/run/sbx/docker.sh", content: dockerSh, mode: "700" }],
    steps: [
      { kind: "boot", order: 30, name: "docker", script: boot },
      { kind: "stop", order: 40, name: "docker", script: stop },
    ],
  }),
})

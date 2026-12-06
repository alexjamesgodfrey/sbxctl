// <repo>/.sbxctl/config.ts: the same as config.toml next to this file, as code. When both exist
// this one is used.
//
// A repo's config.ts runs on the machine of everyone who uses it, so sbx asks each person to
// trust it again whenever a file under .sbxctl/ changes. A config.toml that only extends a
// profile is trusted once.
import { awsState, defineConfig, docker, sleep } from "sbxctl"

export default defineConfig({
  defaultProfile: "app",
  profiles: {
    app: {
      // A profile each person has in their own ~/.config/sbx. Its provider, plugins and
      // settings are this one's too; the plugins listed here are added, and one with the same
      // id (sleep, here) takes the place of theirs.
      extends: "work",
      // The sandboxes are the team's, kept in a DynamoDB table (`sbx state setup` makes it).
      state: awsState({ table: "sbx-state" }),
      cpu: 4,
      memoryMiB: 8192,
      plugins: [docker(), sleep({ idleMinutes: 30, ignore: ["pane:dev"] })],
      image: ["RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq postgresql-client && rm -rf /var/lib/apt/lists/*"],
      ports: [{ name: "web", port: 3000 }],
      repoPanes: { app: [{ label: "dev", command: "./dev.sh" }] },
      preview: { idleMinutes: 15 },
    },
  },
})

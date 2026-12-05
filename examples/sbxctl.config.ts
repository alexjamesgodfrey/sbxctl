// ~/.config/sbx/sbxctl.config.ts on the broker host: config as code. This is the same setup as
// config.toml, next to this file. When both exist in ~/.config/sbx, this one is used.
//
// It needs no package.json: `import ... from "sbxctl"` resolves to the sbxctl that is running.
// Nothing is on by default here: a profile has exactly the plugins you list (plus the base every
// sandbox has: the image, the repos and the setup scripts).
import { aws, claude, codex, defineConfig, docker, github, lazyvim, modal, models, rex, sleep, t3, tailscale } from "sbxctl"
// A plugin of your own, from a file next to this one or from an npm package (docs/plugins.md):
// import { dotfiles } from "./plugins/dotfiles/index.ts"

// Your model proxy, published on the tailnet with `tailscale serve`. It holds the provider keys and
// accepts the placeholder token agents send; the tailnet policy decides who reaches it.
const modelHost = "model-host.example.ts.net:8318"

export default defineConfig({
  defaultProfile: "work",

  // Shared by every profile. A profile's own settings win, and its plugins are added after these.
  // A plugin can be in a profile once, so list here only what every profile uses the same way.
  defaults: {
    plugins: [
      tailscale({ tailnet: "example.ts.net" }), // your tailnet's MagicDNS suffix
      models({
        anthropicBaseUrl: `https://${modelHost}`,
        openaiBaseUrl: `https://${modelHost}/v1`,
        forwards: [modelHost],
      }),
      // Agents in the order of the first-boot layout, top to bottom.
      codex(),
      claude(),
      lazyvim(),
      // T3 before Rex: clients are introduced in this order.
      t3(),
      rex(),
      // A sandbox sleeps after 30 minutes without use, by itself. Without this plugin none does.
      // `sbx activity NAME` shows what counts as use; e.g. sleep({ idleMinutes: 45, ignore: ["pane:dev"] }).
      sleep(),
      // dotfiles({ repo: "you/dotfiles", install: "install.sh" }),
    ],
  },

  profiles: {
    work: {
      provider: modal({ profile: "acme", environment: "dev" }), // a profile in ~/.modal.toml
      plugins: [
        github(), // then `sbx secret github -p work`
        // Then `sbx init -p work` and `sbx aws-setup -p work --aws-profile acme`, which prints the role.
        aws({ roleArn: "arn:aws:iam::123456789012:role/sbx-work", region: "us-west-2" }),
        docker(), // Docker in every sandbox; also selects the VM runtime

        // Optional: also join a company tailnet, only for Tailscale SSH (`ssh build` inside the sandbox).
        // tailscaleSsh({
        //   name: "acme",
        //   tag: "tag:sbx-sandbox",
        //   oauthFile: "~/.config/sbx/profiles/work/tailscale-oauth-acme.json",
        //   ssh: [{ alias: "build", host: "build-server", user: "dev" }],
        // }),

        // Optional: a token for any other service, added to its requests outside the sandbox.
        // `$TOKEN` is a key of the Modal Secret named in `secret`.
        // egressHeader({ domain: "api.example.com", secret: "example-api", headers: { Authorization: "Bearer $TOKEN" } }),
      ],
      repo: "acme/app", // default for `sbx up NAME -p work`
      // Per repo, keyed by its directory name under /work. Panes are started on every boot, after
      // the setup scripts (profiles/work/setup.sh, then profiles/work/repos/app/setup.sh).
      repoPanes: { app: [{ label: "dev", command: "./dev.sh" }] },
    },

    personal: {
      provider: modal({ profile: "me", environment: "dev" }),
      plugins: [github()],
      cpu: 2,
      memoryMiB: 4096,
    },
  },
})

// To vary a shared plugin per profile (say, Codex with an API key in one of them), take it out of
// `defaults` and build the lists with ordinary code:
//
//   const shared = (agents: SandboxPlugin[]) => [tailscale({ tailnet: "example.ts.net" }), ...agents, lazyvim(), t3(), rex(), sleep()]
//   work:     { plugins: [...shared([codex({ auth: "api-key" })]), github()] }   // then `sbx secret openai -p work`
//   personal: { plugins: [...shared([codex(), claude()]), github()] }

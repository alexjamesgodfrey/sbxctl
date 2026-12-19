# Control plane preview

Run this checkout against a control plane that supports device sign-in.

```sh
bun install
bun scripts/dashboard-dev.ts https://sbx.example.com
```

Open http://127.0.0.1:8472/dashboard. Change the port with `PORT`. Refresh after
editing the browser files in `src/control/workspace`. Restart the server after changing
`dashboard-dev.ts`. A restart signs out every preview session.

To share a preview, run these in two terminals. Replace the last address with
the HTTPS origin Cloudflare printed. A quick tunnel lasts until it stops.

```sh
cloudflared tunnel --url http://127.0.0.1:8472
bun scripts/dashboard-dev.ts https://sbx.example.com https://YOUR-HOST.trycloudflare.com
```

The preview accepts just the supplied host. It serves the existing sandbox
monitor with additional pages. It makes no deployment and changes no sign-in
redirects. Visitors see only the sign-in page and the OpenID Connect issuer
until the control plane confirms access. The preview shows runtime connections for
the signed-in user. The dashboard on the control plane also shows the resources
and inputs its [Alchemy stack](../../infra/control/README.md) supplied at deploy time.
Neither view queries AWS or looks up secrets.

Each viewer signs in with the control plane's CLI client. Check the code on
the issuer's page against the one displayed here. The preview keeps tokens
only in memory and gives each browser a separate HttpOnly cookie. Sessions
last up to an hour and end sooner if the issuer expires the token. Use
Sign out to discard the session.

**Writes affect the specified control plane immediately.** The backend checks
permissions on each request. Granting access adds a team entry. Copy the
invitation or open an email draft to share the instructions. The control
plane does not send an email. File-managed users still need a config change.
The history view covers shared changes recorded by the control plane.

Run `bun test test/dashboard-dev.test.ts test/dashboard.test.ts test/control-profiles.test.ts`
to check the preview, monitor and management API without using real credentials.

Sandboxes opens first. Select the account avatar to see personal overrides
for the selected profile. The control plane marks values from the current
user as `yours`. A setting that can be personalized can still inherit its
current value. Google profile pictures appear when the issuer supplies one
for the signed-in account. Otherwise the avatar shows initials.

The primary repository is `sandbox.repo`. Additional repositories are
`sandbox.repos`. The repository index combines the signed-in user's profile
repositories with sandbox inventory. Sandbox counts reflect the primary and additional repositories reported by each sandbox. An extra repository can include a branch as `owner/repo#branch`.

The small local icons are from Modal and exe.dev's favicons, Superlogical's
Rex touch icon and T3 Code's bundled favicon. Other logos come from Iconify's
SVG Logos collection. The generic symbols are Lucide icons.


Run `bun scripts/dashboard-assets.ts` after changing the icon selection or upgrading
the asset dependencies. Commit the generated files in `src/control/workspace` so a
source checkout and a standalone executable both use the same assets.

Add a plugin, provider or settings section to `src/control/marks.ts` under its sbx ID.
The dashboard uses the registry directly. `GET /v1/marks.json` serves the same names,
agent flags, preview field names and embedded images to other clients without a dashboard session.
Keep this catalog public and independent of the profiles on the server.

To refresh a client's offline copy from a checkout, run the following after regenerating
the dashboard assets. The output matches the response from the control plane.

```sh
bun -e 'import { markCatalog } from "./src/control/workspace.ts"; console.log(await markCatalog())' > sbxctl-marks.json
```

// Refresh the subset shipped with sbx. Runtime installations need no icon or font packages.
import logos from "@iconify-json/logos/icons.json"
import { join } from "node:path"
const root = join(import.meta.dir, "../src/control/workspace")
const icons =
  "activity arrow-up-right book-marked book-open bot box boxes brain calendar-clock chevron-right clock code-xml cpu database external-link fingerprint git-branch globe hard-drive history key-round layers layout-dashboard lock-keyhole maximize message-square messages-square minimize moon network panels-top-left pencil play plus server settings settings-2 shield sliders-horizontal square-terminal sun-moon timer trash-2 user-round-plus users workflow x refresh-cw arrow-up-circle".split(
    " ",
  )
const brands =
  "aws aws-cloudfront aws-dynamodb aws-ec2 aws-eks aws-elb aws-rds aws-s3 aws-secrets-manager aws-systems-manager claude-icon git-icon github-icon model-context-protocol-icon openai-icon opencode-icon vercel-icon antigravity codex tailscale".split(
    " ",
  )
const files: Record<string, string> = {}
for (const name of icons)
  files[`icons/${name}.svg`] = await Bun.file(join(import.meta.dir, "../node_modules/lucide-static/icons", name + ".svg")).text()
for (const name of brands) {
  const logo = logos.icons[name as keyof typeof logos.icons] as { body: string; width?: number; height?: number }
  files[`logos/${name}.svg`] =
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${logo.width ?? 256} ${logo.height ?? 256}">${logo.body}</svg>`
}
await Bun.write(join(root, "icons.json"), JSON.stringify(files, null, 2) + "\n")
for (const [to, from] of Object.entries({
  "inter.woff2": "@fontsource-variable/inter/files/inter-latin-wght-normal.woff2",
  "Inter-LICENSE": "@fontsource-variable/inter/LICENSE",
  "Lucide-LICENSE": "lucide-static/LICENSE",
}))
  await Bun.write(join(root, to), Bun.file(join(import.meta.dir, "../node_modules", from)))

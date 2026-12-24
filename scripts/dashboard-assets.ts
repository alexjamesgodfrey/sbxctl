// Refresh the subset shipped with sbx. Runtime installations need no icon or font packages.
import { marks } from "../src/control/marks.ts"
import logos from "@iconify-json/logos/icons.json"
import { join } from "node:path"
const root = join(import.meta.dir, "../src/control/workspace")
const icons =
  "activity arrow-up-right book-marked book-open bot box boxes brain calendar-clock chevron-right clock code-xml cpu database external-link fingerprint git-branch globe hard-drive history key-round layers layout-dashboard lock-keyhole maximize message-square messages-square minimize moon network panels-top-left pencil play plus server settings settings-2 shield sliders-horizontal square-terminal sun-moon timer trash-2 user-round-plus users workflow x refresh-cw arrow-up-circle webhook pause copy".split(
    " ",
  )
const brands =
  "aws-cloudfront aws-ec2 aws-elb aws-secrets-manager aws-systems-manager aws-certificate-manager aws-route53 aws-iam aws-vpc".split(
    " ",
  )
for (const { asset } of Object.values(marks)) {
  if (asset.startsWith("icons/")) icons.push(asset.slice(6, -4))
  if (asset.startsWith("logos/")) brands.push(asset.slice(6, -4))
}
const files: Record<string, string> = {}
for (const name of new Set(icons))
  files[`icons/${name}.svg`] = await Bun.file(join(import.meta.dir, "../node_modules/lucide-static/icons", name + ".svg")).text()
for (const name of new Set(brands)) {
  const logo = logos.icons[name as keyof typeof logos.icons] as { body: string; width?: number; height?: number }
  // The Neovim wordmark includes the square N at the left.
  const width = name === "neovim" ? 122 : logo.width ?? 256
  files[`logos/${name}.svg`] =
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${logo.height ?? 256}">${logo.body}</svg>`
}
await Bun.write(join(root, "icons.json"), JSON.stringify(files, null, 2) + "\n")
for (const [to, from] of Object.entries({
  "inter.woff2": "@fontsource-variable/inter/files/inter-latin-wght-normal.woff2",
  "Inter-LICENSE": "@fontsource-variable/inter/LICENSE",
  "Lucide-LICENSE": "lucide-static/LICENSE",
}))
  await Bun.write(join(root, to), Bun.file(join(import.meta.dir, "../node_modules", from)))

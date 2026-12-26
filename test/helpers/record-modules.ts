/** Preloaded into an `sbx` (`bun --preload`): each script it loads, a line in the file SBX_TEST_LOADED names. */
import { plugin, type Loader } from "bun"
import { appendFileSync, readFileSync } from "node:fs"
import { extname } from "node:path"

const LOADERS: Readonly<Record<string, Loader>> = { ".ts": "ts", ".tsx": "tsx", ".mts": "ts", ".js": "js", ".mjs": "js" }

plugin({
  name: "record what is loaded",
  setup(build) {
    build.onLoad({ filter: /\.(ts|tsx|mts|js|mjs)$/ }, ({ path }) => {
      appendFileSync(process.env.SBX_TEST_LOADED!, `${path}\n`)
      return { contents: readFileSync(path, "utf8"), loader: LOADERS[extname(path)]! }
    })
  },
})

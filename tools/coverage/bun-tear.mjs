// Preload for `tear test` through the source `ui-tear` of coverage.config.json:
// counters of Istanbul over the original source, for the JS host that Tear
// starts with Bun. `bun run test:tear` runs it with
//   BUN_OPTIONS='"--preload=<absolute path of this file>"'
// so every Bun process of the run loads it, and only the host imports `ui/src`.
//
// It uses the instrumenter of vite-istanbul.mjs, so a measured build of the
// page counts the same items and adds up. Unlike bun-istanbul.mjs, which
// writes in `afterAll` of `bun test`, this one writes on `exit`: `tear test`
// is the Tear CLI, not `bun test`, so no `afterAll` of a preload ever runs
// there. The file is named `tear-*.json`, never `bun-*.json`, so what
// `ui-unit` writes is untouched.
import { randomUUID } from "node:crypto"
import { mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { extname, join, resolve } from "node:path"
import { countCoverage } from "./vite-istanbul.mjs"

const dir = process.env.COVERAGE_DIR
if (!dir) throw new Error("COVERAGE_DIR is not set: start it with `node tools/coverage/coverage.mjs run --only ui-tear`")

// Some test files take a list of the global names when they start, and delete
// at the end the names that are not in it. This one has to be there before them.
globalThis.__coverage__ ??= {}
const counters = globalThis.__coverage__

// The host runs with `ui/tear` as its folder, so the page root is pinned to
// `ui`, not to the current folder: `countCoverage` picks `src/**` from it.
const { transform } = countCoverage({ root: resolve(import.meta.dirname, "../../ui") })

Bun.plugin({
  name: "count-coverage",
  setup(build) {
    build.onLoad({ filter: /[\\/]src[\\/][^?]*\.tsx?$/ }, async ({ path }) => {
      const source = readFileSync(path, "utf8")
      const counted = await transform(source, path)
      return { contents: counted?.code ?? source, loader: extname(path).slice(1) }
    })
  },
})

// On `exit` only: with no file counted there is nothing to write, and the run
// fails by itself for having collected nothing.
process.on("exit", () => {
  if (Object.keys(counters).length > 0) {
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, `tear-${randomUUID()}.json`), JSON.stringify(counters))
  }
})

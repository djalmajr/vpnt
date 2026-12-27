// Preload of `bun test`: counters of Istanbul over the original source, for the
// source `ui-unit` of coverage.config.json. It runs in the folder of the page:
//
//   bun test --preload ../tools/coverage/bun-istanbul.mjs src
//
// It uses the instrumenter of vite-istanbul.mjs, so that a measured build of the
// page counts the same items and adds up. A plain `bun test` never loads it.
import { randomUUID } from "node:crypto"
import { readFileSync, writeFileSync } from "node:fs"
import { extname, join } from "node:path"
import { afterAll } from "bun:test"
import { countCoverage } from "./vite-istanbul.mjs"

const dir = process.env.COVERAGE_DIR
if (!dir) throw new Error("COVERAGE_DIR is not set: start it with `node tools/coverage/coverage.mjs run --only ui-unit`")

// Some test files take a list of the global names when they start, and delete
// at the end the names that are not in it. This one has to be there before them.
globalThis.__coverage__ ??= {}
const counters = globalThis.__coverage__

const { transform } = countCoverage()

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

// `bun test` does not fire the exit event in a preload. This runs after the last file.
afterAll(() => {
  // With no file counted there is nothing to write, and the run fails by itself.
  if (Object.keys(counters).length > 0) writeFileSync(join(dir, `bun-${randomUUID()}.json`), JSON.stringify(counters))
})

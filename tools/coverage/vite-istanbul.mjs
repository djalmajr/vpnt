// Vite plugin: counters of Istanbul over the original source, for a measured
// build of the page and for Vitest. Both use it, so both count the same items
// and add up. It needs istanbul-lib-instrument in the project. Use it only
// when COVERAGE_DIR is set: a production build has no counters.
//
//   import { countCoverage } from "./tools/coverage/vite-istanbul.mjs"
//   plugins: [...(process.env.COVERAGE_DIR ? [countCoverage()] : []), react()]
//
// Our adaptation of the skill template: istanbul-lib-instrument is loaded with
// createRequire from the `package.json` of `root` (the page), not by a bare
// import, because this file lives in tools/coverage, outside the page package.
// Everything else is the template.
import { createRequire } from "node:module"
import { join, relative, sep } from "node:path"

// Modules that Vite writes about a file: `job.ts?worker` only starts job.ts.
// The code of the worker itself is `job.ts`, or `job.ts?worker_file` in development.
const WRITTEN_BY_VITE = /[?&](?:worker|sharedworker|raw|url)(?:&|$)/

/**
 * Solid compiles a call inside JSX as a value that can change, in a getter or a
 * memo. The counter of a branch, `cov_x().b[1][0]++`, has a call, so
 * `a={on ? ref : undefined}` would become another program than the real one.
 * `new cov_x_branch(1, 0)` is not compiled that way, and adds to the same place.
 *
 * One difference stays: a condition directly inside a branch of another one,
 * `a() ? <A/> : b() ? <B/> : <C/>`, loses the memo Solid gives it, so a measured
 * page can create <B/> again when b() changes from one true value to another.
 */
function branchesWithoutCalls(code) {
  // The name that the instrumenter gave to this file, so that no text of the file is touched.
  const name = /\bfunction (cov_\w+)\(\)/.exec(code)?.[1]
  if (!name) return code
  const out = code.replace(new RegExp(`\\b${name}\\(\\)\\.b\\[(\\d+)\\]\\[(\\d+)\\]\\+\\+`, "g"), `new ${name}_branch($1, $2)`)
  // At the end, so that no line moves; on its own line, because the last one can be a comment.
  return `${out}\nfunction ${name}_branch(branch, way) { ${name}().b[branch][way]++ }`
}

/** `files` picks the source files by their path from `root`, with forward slashes. */
export function countCoverage({ root = process.cwd(), files = /^src\/.*\.[jt]sx?$/, ignore = /\.(?:test|spec)\.|\.d\.ts$/ } = {}) {
  // The package is installed where the page is, and not beside this file.
  const load = () => createRequire(join(root, "package.json"))("istanbul-lib-instrument").createInstrumenter
  let createInstrumenter
  return {
    name: "count-coverage",
    enforce: "pre",
    async buildStart() {
      createInstrumenter = load()
    },
    async transform(code, id) {
      if (WRITTEN_BY_VITE.test(id)) return null
      const file = id.replace(/\?.*$/, "")
      const path = relative(root, file).split(sep).join("/")
      if (!files.test(path) || ignore.test(path)) return null
      createInstrumenter ??= load()
      const instrumenter = createInstrumenter({
        esModules: true,
        compact: false,
        preserveComments: true,
        produceSourceMap: true,
        // The default finds the global object with new Function, which a content security policy refuses.
        coverageGlobalScope: "globalThis",
        coverageGlobalScopeFunc: false,
        parserPlugins: [...(/\.tsx?$/.test(path) ? ["typescript"] : []), ...(/x$|\.js$/.test(path) ? ["jsx"] : [])],
      })
      const counted = instrumenter.instrumentSync(code, file)
      return { code: /x$/.test(path) ? branchesWithoutCalls(counted) : counted, map: instrumenter.lastSourceMap() }
    },
  }
}

// Collector of the source `demo-e2e` of coverage.config.json: runs the browser
// tests of ui/e2e over a demo server whose page has counters.
//
//   bun tools/coverage/demo-e2e.mjs
//
// The program carries the page inside it, from ui/dist, and the tests start the
// program at target/debug/vpnt. Neither may get counters. So this keeps a second
// tree in target/coverage-demo, with a copy of the sources, its own ui/dist and its
// own target, and runs the tests there. Nothing outside that folder is written, so
// a run that fails or is stopped leaves the normal build as it was.
import { execFileSync } from "node:child_process"
import { copyFileSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, rmSync, symlinkSync } from "node:fs"
import { createRequire } from "node:module"
import { dirname, join, resolve } from "node:path"
import { pathToFileURL } from "node:url"
import { catalogs } from "../../ui/src/i18n.ts"
import { start } from "./start.mjs"
import { countCoverage } from "./vite-istanbul.mjs"

const root = resolve(import.meta.dirname, "../..")
const tree = join(root, "target/coverage-demo")
const ui = join(root, "ui")
const dir = process.env.COVERAGE_DIR
if (!dir) throw new Error("COVERAGE_DIR is not set: start it with `node tools/coverage/coverage.mjs run --only demo-e2e`")

/** The files of the project below these paths: what Git ignores, such as a secret, is not copied. */
function sourcesOf(paths) {
  const listed = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", ...paths], { cwd: root, encoding: "utf8", maxBuffer: 2 ** 26 })
  return listed.split("\0").filter((path) => {
    if (!path || !existsSync(join(root, path))) return false
    if (!lstatSync(join(root, path)).isFile()) throw new Error(`${path} is not a regular file: a link is not copied, because it can lead out of the project`)
    return true
  })
}

/** Every file that an earlier run left below a path of the second tree. */
function copiesOf(path) {
  if (!existsSync(join(tree, path))) return []
  if (!lstatSync(join(tree, path)).isDirectory()) return [path]
  return readdirSync(join(tree, path)).filter((name) => !["node_modules", "dist"].includes(name)).flatMap((name) => copiesOf(join(path, name)))
}

// What the program, the page around the tests and the tests are made of. A file that
// is the same stays, with its time, so that cargo builds only what changed.
const SOURCES = ["Cargo.toml", "Cargo.lock", "build.rs", "src", "native", "packaging", "scripts", "ui/src/locales", "ui/e2e", "ui/package.json", "ui/tsconfig.json"]
mkdirSync(tree, { recursive: true })
const wanted = new Set(sourcesOf(SOURCES))
for (const path of SOURCES.flatMap(copiesOf)) if (!wanted.has(path)) rmSync(join(tree, path))
for (const path of wanted) {
  const [from, to] = [join(root, path), join(tree, path)]
  if (existsSync(to) && readFileSync(from).equals(readFileSync(to))) continue
  mkdirSync(dirname(to), { recursive: true })
  copyFileSync(from, to)
}
if (!existsSync(join(tree, "ui/node_modules"))) symlinkSync(join(ui, "node_modules"), join(tree, "ui/node_modules"))

const { build } = await import(pathToFileURL(createRequire(join(ui, "package.json")).resolve("vite")).href)
process.chdir(ui)
await build({ root: ui, configFile: join(ui, "vite.config.ts"), logLevel: "warn", plugins: [countCoverage({ root: ui })], build: { outDir: join(tree, "ui/dist"), emptyOutDir: true } })

await start(["nice", "-n", "19", "cargo", "+1.99.0", "build", "--locked", "--bin", "vpnt"], { cwd: tree, env: { ...process.env, CARGO_TARGET_DIR: join(tree, "target") } })

const all = Object.values(catalogs)
const screens = { preferences: "preferences", log: "log", about: "about", newVpn: "new" }
const titles = {
  titles: Object.fromEntries(all.flatMap((texts) => Object.entries(screens).map(([key, screen]) => [texts[key], screen]))),
  panel: all.map((texts) => texts.vpns),
  firstUse: all.flatMap((texts) => [texts.welcomeTitle, texts.update, texts.helperInstalled]),
}
await start(["bun", "run", "test:e2e", "--strict-cache"], {
  cwd: join(tree, "ui"),
  env: {
    ...process.env,
    PLAYWRIGHT_BROWSERS_PATH: process.env.PLAYWRIGHT_BROWSERS_PATH ?? join(root, ".tmp/e2e-browsers"),
    E2E_REPLAY_ONLY: "1",
    NODE_OPTIONS: `"--import=${join(import.meta.dirname, "browser-hook.mjs")}"`,
    COVERAGE_ENGINE: join(ui, "node_modules/@e2e-dev/web/package.json"),
    COVERAGE_TITLES: JSON.stringify(titles),
  },
})

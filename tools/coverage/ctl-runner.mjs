// Starts the integration tests of `vpnt ctl` for the source `ctl-integration` of
// coverage.config.json, and reports each command they run with its exit code.
// Cargo calls it in the place of the tests (COVERAGE_RUNNER, in rust-lcov.mjs):
//
//   node tools/coverage/ctl-runner.mjs <the built tests> <their arguments>
//
// The tests start the program by a path written in them when they are built. So
// while they run, a small script has that path: it starts the real program, with
// the same arguments and input, writes one line and ends with the same exit code.
// This happens only in the build folder of the coverage. The arguments are not
// kept: only the name of the command, when it is one of the list.
import { execFileSync, spawn } from "node:child_process"
import { chmodSync, existsSync, renameSync, rmSync, writeFileSync } from "node:fs"
import { dirname, join, resolve } from "node:path"

const [tests, ...args] = process.argv.slice(2)
const dir = process.env.COVERAGE_DIR
const program = join(dirname(dirname(resolve(tests))), "vpnt")
const real = `${program}.measured`

function restore() {
  if (existsSync(real)) renameSync(real, program)
}

// The build of rust-lcov.mjs only lists the tests, and starts no program.
if (!args.includes("--list")) {
  if (!dir) throw new Error("COVERAGE_DIR is not set")
  const build = process.env.CARGO_LLVM_COV_TARGET_DIR
  if (!build || !program.startsWith(`${resolve(build)}/`)) throw new Error(`${program} is not in the build folder of the coverage`)
  const ids = JSON.parse(execFileSync("node", ["tools/coverage/surfaces.mjs", "command"], { encoding: "utf8" })).map(({ id }) => id)
  // A longer name first: `ovpn inspect-route` and `ovpn inspect` are two words each, `log` is one.
  const cases = ids.sort((a, b) => b.split(" ").length - a.split(" ").length).map((id) => `  "ctl ${id}"${id.includes(" ") ? "" : `|"ctl ${id} "*`}) id="${id}" ;;`)
  rmSync(real, { force: true })
  renameSync(program, real)
  writeFileSync(program, `#!/bin/sh
"$0.measured" "$@"
code=$?
id=
case "$1 $2\${3+ $3}" in
${cases.join("\n")}
esac
if [ -n "$id" ]; then
  printf '{"surface":"command","id":"%s","outcome":"%s"}\\n' "$id" "$code" >> "$COVERAGE_DIR/surface-ctl-$$.jsonl"
fi
exit $code
`)
  chmodSync(program, 0o755)
}

const child = spawn(tests, args, { stdio: "inherit" })
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => child.kill(signal))
child.on("error", (error) => {
  restore()
  throw error
})
child.on("exit", (code) => {
  restore()
  process.exit(code ?? 1)
})

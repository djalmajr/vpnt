// Prints what the project offers, for the lists of coverage.config.json. It
// reads the sources that decide it, so that no list is written by hand:
//
//   node tools/coverage/surfaces.mjs screen    the pages of `Route`, in ui/src/navigation.ts
//   node tools/coverage/surfaces.mjs command   the commands of CTL_USAGE, in src/cli.rs
import { existsSync, readFileSync } from "node:fs"

const read = (path) => readFileSync(path, "utf8")

function fail(message) {
  console.error(message)
  process.exit(1)
}

/** Every `page` of the type `Route`, with the file of its screen when it has one. */
function screens() {
  const file = "ui/src/navigation.ts"
  const route = /export type Route =([\s\S]*?);\nexport /.exec(read(file))?.[1]
  if (!route) fail(`${file} has no type Route`)
  const pages = [...route.matchAll(/\bpage: ((?:"[a-z-]+"(?: \| )?)+)/g)].flatMap(([, names]) => [...names.matchAll(/"([a-z-]+)"/g)].map(([, name]) => name))
  return pages.map((id) => {
    const own = `ui/src/screens/${id[0].toUpperCase()}${id.slice(1)}.tsx`
    return { id, files: ["ui/src/App.tsx", file, ...(existsSync(own) ? [own] : [])] }
  })
}

/**
 * Every command of the usage text, with its exit codes. `exit_code` and `run`
 * of src/ctl/mod.rs give the ones of all commands: 0 done, 1 refused, 2 wrong
 * usage, 3 the app is not running, 4 local failure. A command that follows an
 * attempt has two more, from `finish` of src/ctl/agent_view.rs: 5 the time ended,
 * 6 a person is needed.
 */
function commands() {
  const file = "src/cli.rs"
  const usage = /pub const CTL_USAGE: &str = "vpnt ctl ([^"]+)";/.exec(read(file))?.[1]
  if (!usage) fail(`${file} has no CTL_USAGE`)
  const files = [file, "src/ctl/mod.rs", "src/ctl/agent_view.rs", "src/ctl/client.rs"]
  // The bars between two commands have spaces; the ones of `<path|->` have none.
  return usage.split(" | ").map((text) => {
    const words = text.split(" ")
    const id = words.slice(0, words.findIndex((word) => !/^[a-z-]+$/.test(word) || word.startsWith("--")) >>> 0).join(" ")
    if (id === "") fail(`${file}: cannot read the command ${JSON.stringify(text)}`)
    return { id, outcomes: ["0", "1", "2", "3", "4", ...(text.includes("[--wait ") ? ["5", "6"] : [])], files }
  })
}

const lists = { screen: screens, command: commands }
const kind = process.argv[2]
if (!Object.hasOwn(lists, kind)) fail(`usage: node tools/coverage/surfaces.mjs ${Object.keys(lists).join("|")}`)
const items = lists[kind]()
if (items.length === 0) fail(`the list of ${kind} is empty`)
console.log(JSON.stringify(items))

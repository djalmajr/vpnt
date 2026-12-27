// Collector of the Rust sources of coverage.config.json: runs tests under
// `cargo llvm-cov` and writes one LCOV file, `product.lcov`, in COVERAGE_DIR.
//
//   node tools/coverage/rust-lcov.mjs <arguments of cargo llvm-cov> -- <arguments of the tests>
//
// In Rust the tests live in the files of the product, and `cargo llvm-cov` counts
// them too: a test always runs, so the numbers would grow with each new test. This
// takes out what the compiler builds only for the tests: every item below an
// attribute `#[cfg(test)]` or `#[cfg(all(test, ...))]`. The files that have only
// tests are in `ignore` of the platform. It needs the page built in ui/dist,
// because src/assets.rs includes it.
import { execFileSync } from "node:child_process"
import { readFileSync, rmSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { pathToFileURL } from "node:url"
import { start } from "./start.mjs"

/** The source with the text of comments, strings and characters turned into spaces. No place moves. */
export function bareRust(text) {
  let out = ""
  let at = 0
  const blank = (end) => {
    out += text.slice(at, end).replace(/[^\n]/g, " ")
    at = end
  }
  while (at < text.length) {
    const rest = text[at]
    if (text.startsWith("//", at)) {
      const end = text.indexOf("\n", at)
      blank(end < 0 ? text.length : end)
    } else if (text.startsWith("/*", at)) {
      let depth = 0
      let end = at
      do {
        if (text.startsWith("/*", end)) [depth, end] = [depth + 1, end + 2]
        else if (text.startsWith("*/", end)) [depth, end] = [depth - 1, end + 2]
        else end += 1
      } while (depth > 0 && end < text.length)
      blank(end)
    } else if (/[A-Za-z_]/.test(rest)) {
      const raw = /^(?:b|c)?r(#*)"/.exec(text.slice(at, at + 260))
      if (raw) {
        const end = text.indexOf(`"${raw[1]}`, at + raw[0].length)
        blank(end < 0 ? text.length : end + 1 + raw[1].length)
      } else {
        // A whole word, so that the `r` at the end of a name starts no string.
        const word = /^\w+/.exec(text.slice(at, at + 260))[0]
        out += word
        at += word.length
      }
    } else if (rest === '"') {
      let end = at + 1
      while (end < text.length && text[end] !== '"') end += text[end] === "\\" ? 2 : 1
      blank(Math.min(end + 1, text.length))
    } else if (rest === "'") {
      // A character, or else the name of a lifetime.
      const char = /^'(?:\\(?:u\{[^}]*\}|x..|.)|[^\\'])'/su.exec(text.slice(at, at + 16))
      if (char) blank(at + char[0].length)
      else {
        out += rest
        at += 1
      }
    } else {
      out += rest
      at += 1
    }
  }
  return out
}

/** The place after the bracket that closes the one at `from`. */
function closing(bare, from) {
  let depth = 0
  for (let at = from; at < bare.length; at += 1) {
    if ("([{".includes(bare[at])) depth += 1
    else if (")]}".includes(bare[at])) {
      depth -= 1
      if (depth === 0) return at + 1
    }
  }
  return bare.length
}

/** Whether a condition of `cfg` is true only in a build of the tests. */
function onlyTests(condition) {
  const text = condition.trim()
  if (text === "test") return true
  const inner = /^all\s*\(([\s\S]*)\)$/.exec(text)?.[1]
  if (inner === undefined) return false
  let from = 0
  let depth = 0
  for (let at = 0; at <= inner.length; at += 1) {
    if (inner[at] === "(") depth += 1
    else if (inner[at] === ")") depth -= 1
    else if (at === inner.length || (inner[at] === "," && depth === 0)) {
      if (onlyTests(inner.slice(from, at))) return true
      from = at + 1
    }
  }
  return false
}

const ITEM = /^(?:pub(?:\s*\([^)]*\))?\s+)?(?:default\s+)?(?:(?:async|unsafe|const|extern(?:\s+" *")?)\s+)*(fn|mod|impl|trait|struct|enum|union|macro_rules!|use|static|const|type|let|extern)\b/

// After the `}` of a pattern, of a constant in a type or of a value, the item goes on.
const GOES_ON = /^\s*(?:else\b|\.|\?|=(?!=)|>|,|\|)/

// After the pattern of a match arm comes its guard; after a statement, `if` is another one.
const GUARD = /^\s*if\b/
const STATEMENT = /^(?:\{|'\w+\s*:|(?:if|match|for|while|loop|unsafe|async)\b|[\w:]+\s*!)/

/** Where the item that starts at `from` ends. */
function endOfItem(bare, from) {
  // `const X`, `use`, `let`: the braces inside belong to the value.
  const kind = ITEM.exec(bare.slice(from, from + 200))?.[1]
  const value = ["use", "static", "const", "type", "let"].includes(kind)
  const field = kind === undefined
  const pattern = field && !STATEMENT.test(bare.slice(from, from + 200))
  let angles = 0
  for (let at = from; at < bare.length; at += 1) {
    if ("([{".includes(bare[at])) {
      const end = closing(bare, at)
      if (bare[at] === "{" && !value && !GOES_ON.test(bare.slice(end, end + 40)) && !(pattern && GUARD.test(bare.slice(end, end + 40)))) return end
      at = end - 1
    } else if (field && opensType(bare, at)) angles += 1
    else if (angles > 0 && bare[at] === ">" && !"-=".includes(bare[at - 1])) angles -= 1
    else if (bare[at] === ";" || (field && angles === 0 && bare[at] === ",")) return at + 1
    else if (")]}".includes(bare[at])) return at
  }
  return bare.length
}

/** Whether the `<` here opens the types of `A<B, C>`: the one that compares has a space on both sides. */
const opensType = (bare, at) => bare[at] === "<" && !/[<=]/.test(bare[at + 1] ?? "") && bare[at - 1] !== "<" && !(/\s/.test(bare[at - 1]) && /\s/.test(bare[at + 1] ?? " "))

/** Where the block around `at` starts, or -1 in the file itself. */
function blockAround(bare, at) {
  let depth = 0
  for (let place = at - 1; place >= 0; place -= 1) {
    if (bare[place] === "}") depth += 1
    else if (bare[place] === "{") {
      if (depth === 0) return place
      depth -= 1
    }
  }
  return -1
}

/** The lines, as `[first, last]`, of what only a build of the tests has. */
export function testLines(text) {
  const bare = bareRust(text)
  const lineAt = (place) => bare.slice(0, place).split("\n").length
  const out = []
  let done = 0
  for (const m of bare.matchAll(/#\s*(!?)\s*\[\s*cfg\s*\(/g)) {
    if (m.index < done) continue
    const open = m.index + m[0].length - 1
    const close = closing(bare, open)
    if (!onlyTests(bare.slice(open + 1, close - 1))) continue
    if (m[1] === "!") {
      // `#![cfg(test)]` is about the block it is in, or the whole file.
      const block = blockAround(bare, m.index)
      done = block < 0 ? bare.length : closing(bare, block)
      out.push([block < 0 ? 1 : lineAt(block), lineAt(done - 1)])
      continue
    }
    let from = closing(bare, bare.indexOf("[", m.index))
    for (;;) {
      from += /^\s*/.exec(bare.slice(from))[0].length
      if (!/^#\s*\[/.test(bare.slice(from, from + 20))) break
      from = closing(bare, bare.indexOf("[", from))
    }
    done = endOfItem(bare, from)
    out.push([lineAt(m.index), lineAt(done - 1)])
  }
  return out
}

/**
 * The LCOV text without the lines and functions of the tests, and with one
 * function for each line where one starts. The compiler makes a copy of a generic
 * function for each type it is used with, the closures of the tests included, so
 * without this the total would grow with the tests. Two closures that start on
 * one line count as one, which ran when one of them ran.
 */
export function ofProduct(lcov, read) {
  return lcov
    .split("end_of_record\n")
    .map((record) => {
      const file = /^SF:(.*)$/m.exec(record)?.[1]
      if (file === undefined) return record
      const text = read(file)
      const source = bareRust(text).split("\n")
      const ranges = testLines(text)
      const isTest = (line) => ranges.some(([first, last]) => line >= first && line <= last)
      const starts = new Map() // the name in the data -> its line
      const ran = new Map() // line -> how many times its functions ran, in the order of the data
      const rest = []
      for (const row of record.split("\n")) {
        const [, kind, number, name] = /^(FN|FNDA|DA|BRDA):(\d+),(.*)$/.exec(row) ?? []
        // The totals are of the whole file, and the report counts for itself.
        if (/^(?:FNF|FNH|LF|LH|BRF|BRH):/.test(row)) continue
        if (kind === "FN") starts.set(name, Number(number))
        else if (kind === "FNDA") {
          if (!starts.has(name)) throw new Error(`${file}: FNDA of ${name}, which has no FN before it`)
          const line = starts.get(name)
          if (!isTest(line)) ran.set(line, (ran.get(line) ?? 0) + Number(number))
        } else if (kind === undefined || !isTest(Number(number))) rest.push(row)
      }
      const nameAt = (line) => /\bfn\s+(\w+)/.exec(source[line - 1])?.[1] ?? "{closure}"
      const functions = [...ran].map(([line, times]) => [`FN:${line},${nameAt(line)}`, `FNDA:${times},${nameAt(line)}`])
      const head = rest.findIndex((row) => row.startsWith("SF:")) + 1
      return [...rest.slice(0, head), ...functions.map(([fn]) => fn), ...functions.map(([, count]) => count), ...rest.slice(head)].join("\n")
    })
    .join("end_of_record\n")
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const dir = process.env.COVERAGE_DIR
  if (!dir) {
    console.error("COVERAGE_DIR is not set: start it with `node tools/coverage/coverage.mjs run --only <source>`")
    process.exit(2)
  }
  const whole = join(dir, "whole.lcov")
  const args = process.argv.slice(2)
  const cut = args.includes("--") ? args.indexOf("--") : args.length
  // COVERAGE_RUNNER is a script, with its path from the root, that starts the tests in the place of cargo.
  const env = { ...process.env }
  if (env.COVERAGE_RUNNER) {
    const host = /^host: (.+)$/m.exec(execFileSync("rustc", ["+1.99.0", "-vV"], { encoding: "utf8" }))[1]
    env[`CARGO_TARGET_${host.toUpperCase().replaceAll("-", "_")}_RUNNER`] = `node ${env.COVERAGE_RUNNER}`
  }
  const cargo = (first, more) => start([...first, "cargo", "+1.99.0", "llvm-cov", ...more], { env })
  // The build gives way to other work. The tests do not: some of them give a child
  // process a few milliseconds to end, and would fail at a low priority. So the
  // second command builds and only lists the tests, and the third one runs them.
  // The first one takes away the build and the counters of the last run: with
  // `--no-report` nothing else does, and an old run would add to this one.
  await cargo([], ["clean", "--workspace"])
  await cargo(["nice", "-n", "19"], [...args.slice(0, cut), "--no-report", "--", "--list", "--format=terse"])
  await cargo([], [...args.slice(0, cut), "--no-clean", "--lcov", "--output-path", whole, ...args.slice(cut)])
  writeFileSync(join(dir, "product.lcov"), ofProduct(readFileSync(whole, "utf8"), (file) => readFileSync(file, "utf8")))
  rmSync(whole)
}

// The format of SKILL_VERSION, the marker of the skill the scripts of this
// folder were copied from. It reads no installed skill: it checks only the file
// in this folder.
//
//   node --test tools/coverage/SKILL_VERSION.test.mjs
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { test } from "node:test"
import { fileURLToPath } from "node:url"

const text = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "SKILL_VERSION"), "utf8")
const lines = text.endsWith("\n") ? text.slice(0, -1).split("\n") : text.split("\n")

test("SKILL_VERSION has exactly the three lines, in order", () => {
  assert.deepEqual(lines.map((line) => line.split(":")[0]), ["source", "skill", "commit"])
})

test("SKILL_VERSION names a source and a skill, and a commit of 40 hex digits", () => {
  const [source, skill, commit] = lines.map((line) => line.slice(line.indexOf(":") + 1).trim())
  assert.notEqual(source, "")
  assert.notEqual(skill, "")
  assert.match(commit, /^[0-9a-f]{40}$/)
})

test("SKILL_VERSION has no extra content", () => {
  assert.equal(lines.length, 3)
  for (const line of lines) assert.match(line, /^[a-z]+: \S+$/)
})

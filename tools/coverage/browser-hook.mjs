// Reads the counters of every page that a browser of Playwright opens, and the
// screens each page showed, without a change in the tests. From the template of
// the skill, for the source `demo-e2e` of coverage.config.json. demo-e2e.mjs
// loads it in the runner:  NODE_OPTIONS="--import=<absolute path of this file>"
//
// The page must carry the counters of vite-istanbul.mjs. They are read just before
// the page closes or opens another document, so nothing here changes what a test
// sees. A page that leaves by itself loses its counters, and that is said.
//
// Our adaptation of the skill template: screens are headings of the page
// (COVERAGE_TITLES), not URL paths, and the one playwright-core copy of the
// e2e engine is named by COVERAGE_ENGINE. The template's COVERAGE_SCREENS /
// COVERAGE_ORIGIN path reporting does not fit this page. From the template:
// the `watchedForCoverage` guard in watchContext.
import { appendFileSync, realpathSync, renameSync, writeFileSync } from "node:fs"
import { createRequire } from "node:module"
import { join } from "node:path"

const { COVERAGE_DIR: dir, COVERAGE_TITLES: titles, COVERAGE_ENGINE: engine } = process.env

const merged = {}
const reported = new Set()
let lost = 0
const add = (a, b) => (Array.isArray(a) ? a.map((n, i) => n + b[i]) : a + b)
const shape = (file) => JSON.stringify([file.fnMap, file.statementMap, file.branchMap])

/**
 * Runs in the page, before its own code: notes each screen it shows. The page has
 * no address for a screen, so its heading says it. `titles` maps the headings that
 * belong to one screen. Two screens need more: a profile shows its own name, and is
 * known by its form; the first use has the title of the panel, and is known by the
 * text below it.
 */
function watchScreens({ titles, panel, firstUse }) {
  const seen = new Set()
  globalThis.__coverageScreens = seen
  const text = (selector) => document.querySelector(selector)?.textContent?.trim()
  const look = () => {
    const title = text("header.header h1")
    if (title === undefined) return
    if (document.querySelector("form.profile-form")) seen.add("profile")
    else if (firstUse.includes(text(".empty > strong"))) seen.add("onboarding")
    else if (panel.includes(title) && !document.querySelector("header.with-back")) seen.add("panel")
    else if (Object.hasOwn(titles, title)) seen.add(titles[title])
  }
  new MutationObserver(look).observe(document, { childList: true, subtree: true, characterData: true })
}

function keep({ counters, screens }) {
  for (const [path, file] of Object.entries(counters)) {
    const old = merged[path]
    if (!old) merged[path] = file
    else if (shape(old) !== shape(file)) throw new Error(`${path} has two builds in one process`)
    else for (const kind of ["s", "f", "b"]) for (const id of Object.keys(old[kind])) old[kind][id] = add(old[kind][id], file[kind][id])
  }
  const out = join(dir, `browser-${process.pid}.json`)
  writeFileSync(`${out}.tmp`, JSON.stringify(merged))
  renameSync(`${out}.tmp`, out)
  for (const id of screens) {
    if (reported.has(id)) continue
    reported.add(id)
    appendFileSync(join(dir, `surface-browser-${process.pid}.jsonl`), `${JSON.stringify({ surface: "screen", id })}\n`)
  }
}

function lose() {
  lost += 1
  // `run` reads this file, and says it in the run and in the report.
  writeFileSync(join(dir, `warning-browser-${process.pid}.txt`), `${lost} page(s) of one process ended without their counters: the numbers are lower than what ran\n`)
}

function watchPage(page) {
  // Whether the document of now has counters that were not read yet.
  let open = false
  page.on("domcontentloaded", () => {
    if (open) lose()
    open = /^https?:/.test(page.url())
  })
  page.collectCoverage = async () => {
    if (!open || page.isClosed()) return
    open = false
    try {
      const found = await page.evaluate(() => ({ counters: globalThis.__coverage__ ?? null, screens: [...(globalThis.__coverageScreens ?? [])] }))
      if (found.counters) return keep(found)
    } catch {
      // said below, with the page that has no counters at all
    }
    lose()
  }
  for (const name of ["goto", "reload", "goBack", "goForward", "close"]) {
    const act = page[name].bind(page)
    page[name] = async (...args) => {
      await page.collectCoverage()
      return act(...args)
    }
  }
}

async function watchContext(context) {
  if (context.watchedForCoverage) return context
  context.watchedForCoverage = true
  await context.addInitScript(watchScreens, JSON.parse(titles))
  context.pages().forEach(watchPage)
  context.on("page", watchPage)
  const close = context.close.bind(context)
  context.close = async (...args) => {
    for (const page of context.pages()) await page.collectCoverage?.()
    return close(...args)
  }
  return context
}

function watchBrowser(browser) {
  const newContext = browser.newContext.bind(browser)
  browser.newContext = async (...args) => watchContext(await newContext(...args))
  const close = browser.close.bind(browser)
  browser.close = async (...args) => {
    for (const context of browser.contexts()) for (const page of context.pages()) await page.collectCoverage?.()
    return close(...args)
  }
  return browser
}

if (dir) {
  // The copy of playwright-core that the runner uses, through its real folder.
  const { chromium } = createRequire(realpathSync(engine))("playwright-core")
  const launch = chromium.launch.bind(chromium)
  chromium.launch = async (...args) => watchBrowser(await launch(...args))
}

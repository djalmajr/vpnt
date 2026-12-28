// Starts a program for a collector. When the collector is stopped, everything the
// program started stops too: cargo and the test runner have programs of their own.
import { spawn } from "node:child_process"

let child = null
let stopped = false
for (const signal of ["SIGINT", "SIGTERM"])
  process.on(signal, () => {
    stopped = true
    if (child === null) process.exit(143)
    process.kill(-child.pid, signal)
  })

/** Waits for the end; anything but success ends the collector with the same code. */
export async function start([program, ...args], options = {}) {
  const code = await new Promise((done, fail) => {
    // A group of its own, with one number for all that it starts.
    child = spawn(program, args, { stdio: "inherit", ...options, detached: true })
    child.on("error", fail)
    child.on("exit", (status) => done(status ?? 143))
  })
  child = null
  if (stopped || code !== 0) process.exit(code || 143)
}

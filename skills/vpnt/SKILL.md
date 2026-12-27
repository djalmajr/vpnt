---
name: vpnt
description: Check, connect, reconnect or disconnect the VPNs of the VPN Tray app (vpnt) on this computer, through its MCP tools or the vpnt ctl command. Use when a host behind a VPN stops answering, when work depends on a VPN, or when the person asks about a VPN.
---

# vpnt

VPN Tray keeps the VPN connections of this computer. Everything you do here also affects the
person and every other program that uses the same VPN.

Use the MCP tools (`vpn_status`, `vpn_connect` and the others). Without them, use `vpnt ctl`:
see [the last section](#without-the-mcp-server).

## Look before you act

Call `vpn_status`. For each VPN, read:

- `state`: `connected` is up. `connecting`, `verifying`, `unresponsive` and `reconnecting` mean
  that the app is already working on it. `off` means that it is not connected; someone may have
  turned it off on purpose. `dropped`, `gateway_timeout` and `offline` mean that it failed.
- `session.lastDrop`: when it failed last, and why.
- `session.needsPerson`: when it is not null, only a person can solve it. Do not try.
- `profile.kind`: `ovpn` signs each connection with a certificate, and the person approves it on
  the phone or in a dialog of the app.

A host that does not answer does not prove that the VPN is down. If the state is `connected`,
call `vpn_probe`, then `vpn_status`, before you blame the VPN.

## Bring back a VPN that failed

The app may already be on it. When `preferences.reconnect` in `vpn_status` is true, it reconnects by
itself a VPN that was up and `dropped`, 15 seconds to 5 minutes after each failure, except `ovpn`
ones. If your task can wait, wait a minute and read `vpn_status` again. Your own `vpn_connect` takes
the place of those attempts: if it fails, the app does not go on trying, so tell the person.

1. Take the profile that your task needs, and only that one.
2. If its `kind` is `ovpn`, stop: read the next section first.
3. Call `vpn_connect`. It waits for the tunnel. If the app is already connecting, it waits for that
   attempt. Use `vpn_reconnect` only when the state is `connected` or `unresponsive` and the probe
   shows no traffic, because it drops the tunnel first.
4. On `wait_timeout`, read `vpn_status` before you do anything else: the attempt continues in the
   app.
5. On any other error, try once more at most. Then stop and tell the person the `error.code` and
   what `vpn_log` shows.

If the VPN is `off` and nobody asked for it, ask before you connect it.

## When a person has to act

- **Approval.** Never connect or reconnect an `ovpn` profile, or one that shows
  `awaiting_approval`, on your own. Ask first, and wait for the person to say that they are there:
  the request expires in less than a minute. A scheduled or unattended task does not connect these
  profiles; it reports that the VPN is down.
- **`credentials_rejected`.** Stop at the first one. Do not try again, not even later in the same
  task: repeated attempts can lock the account. The person corrects the password in the app.
- **Any other error with `exitCode` 6.** Say what is missing. Never ask for a password, PIN or
  key in the chat, and never look for one in files.

## Do not take the VPN from others

- Do not disconnect or reconnect a VPN that is `connected` and working, unless the person asked.
- Do not disconnect a VPN because your task ended, unless your task connected it and nobody else
  can be using it.
- Do not call `app_quit` with `disconnect: true` unless the person asked to disconnect every VPN.
- Two computers with the same account can drop each other. If a VPN falls again right after each
  connection, stop and say so.

## Without the MCP server

| Tool | Command |
|---|---|
| `vpn_status` | `vpnt ctl status --json` |
| `vpn_log` | `vpnt ctl log <profile> --json` |
| `vpn_connect` | `vpnt ctl connect <profile> --wait 45 --json` |
| `vpn_reconnect` | `vpnt ctl reconnect <profile> --wait 45 --json` |
| `vpn_disconnect` | `vpnt ctl disconnect <profile> --json` |
| `vpn_probe` | `vpnt ctl probe <profile> --json` |

`<profile>` is the id or the exact name. Exit codes, the same as `exitCode` in the tools: 0 done,
1 failed, 2 wrong arguments, 3 the app is closed, 4 no valid answer from the app (after an update, it
may still be the old version), 5 the wait ended, 6 a person has to act. The same rules apply. If the
app is closed, ask the person to open it.

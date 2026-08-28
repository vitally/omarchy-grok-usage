# Grok Usage

Grok on the Omarchy agents panel. Opens on your default coding agent.

**ID:** `vt.grok-usage`
**Author:** Vitally Tezhe
**License:** MIT

Stock Omarchy already shows Claude, Codex, and Fireworks on the robot-head
Agents widget. This plugin is that same panel, plus:

- a **Grok** collector (SuperGrok weekly pool, plan name, local session stats)
- the panel **opens on your default coding agent** (`omarchy default agent`)
  instead of the first id alphabetically

Enabling it replaces `omarchy.agents` in the bar. Removing it puts the stock
widget back.

This is a JavaScript port of
[calmasacow/omarchy-grok-usage](https://github.com/calmasacow/omarchy-grok-usage).
The collector is rewritten from Python to a dependency-free Node.js script
(`scripts/omarchy-agent-usage-grok.js`); the panel QML is adapted from
Omarchy's first-party Agents plugin. Unofficial. Not affiliated with xAI or
Omarchy.

## Install

Grok Build must already be signed in (`grok login`), and a JavaScript runtime
(`node` or `bun`) must be on the shell's `PATH`. The collector is a single
dependency-free script that both runtimes execute unchanged; the plugin
auto-detects which are installed and picks one.

```sh
omarchy plugin add https://github.com/vitally/omarchy-grok-usage.git --enable
```

Left-click the robot head. The Grok chip should be selected if your default
agent is `grok`.

## Usage

| Control | Action |
|---------|--------|
| Left-click | Open / close the usage panel |
| Right-click | Launch the default coding agent |
| Middle-click | Next subscription |
| `h` / `l` | Switch subscription |
| `r` or Enter | Refresh |
| Esc | Close |

## Configure

| Setting | Type | Default | Description |
|---------|------|---------|-------------|
| `runtime` | enum | `auto` | Which runtime runs the Grok collector: `auto` (prefer node, fall back to bun), `node`, or `bun`. |

The runtime is also selectable at the bottom of the usage panel
(**Collector runtime**). If you pick `node` or `bun` and that runtime is
later removed, the plugin silently falls back to whichever one remains
(every refresh re-checks what is installed).

## Remove

```sh
omarchy plugin remove vt.grok-usage
```

## How it works

The stock panel only *displays* JSON in `~/.local/state/omarchy/agents/usage/`.
Packaged `omarchy-agent-usage-update` scans `$OMARCHY_PATH/bin`, so Grok cannot
live there. This plugin runs `scripts/omarchy-agent-usage-grok.js` after each
refresh and writes `grok.json`.

The collector reads the login already in `~/.grok/auth.json` and asks the same
CLI-proxy billing endpoints Grok Build uses for `/usage`. Authenticated
requests stay on `cli-chat-proxy.grok.com` and refuse cross-origin redirects
so the Grok token is not forwarded. Usage files are opened as regular files
with a size cap (`O_NOFOLLOW`, `O_NONBLOCK`); QML never `FileView`-reads them.
No tokens are stored in this repository.

| File | Role |
|------|------|
| `Panel.qml` | Bar icon + usage dashboard |
| `Main.qml` | Discover records, refresh collectors, prefer default agent |
| `Agent.qml` | Bounded read of one agent's record |
| `scripts/omarchy-agent-usage-grok.js` | Session scan + SuperGrok billing probe |

## Requirements

- [Omarchy](https://omarchy.org/)
- Grok Build signed in (`grok login`)
- `node` or `bun` (the collector is a dependency-free script that runs on
  either; no npm dependencies)

## Tests

```sh
node test/collector.test.js
```

## License

MIT. Panel QML is adapted from Omarchy's first-party Agents plugin; the
collector is a JavaScript port of `calmasacow/omarchy-grok-usage`.

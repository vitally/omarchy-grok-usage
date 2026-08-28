import QtQuick
import Quickshell
import Quickshell.Io

// Headless Grok usage collector. Writes grok.json for stock omarchy.agents;
// this plugin has no bar widget of its own.
Item {
  id: root
  visible: false

  property var shell: null
  property var manifest: null
  property var pluginRegistry: null
  property string omarchyPath: Quickshell.env("OMARCHY_PATH") || ""

  readonly property int refreshIntervalSec: 900
  readonly property int retryIntervalMs: 30000
  readonly property int maxStdoutChars: 1024 * 1024

  readonly property string pluginDir: {
    var raw = String(Qt.resolvedUrl("."))
      .replace(/^file:\/\//, "")
      .replace(/\/$/, "")
    try {
      return decodeURIComponent(raw)
    } catch (e) {
      return raw
    }
  }
  readonly property string collector: {
    var dir = String(root.pluginDir || "")
    if (dir === "" || dir.indexOf("\x00") >= 0) return ""
    var parts = dir.split("/")
    for (var i = 0; i < parts.length; i++) if (parts[i] === "..") return ""
    return dir + "/scripts/omarchy-agent-usage-grok.js"
  }

  property string chosenRuntime: ""
  property bool runtimeChecked: false
  property string pendingKind: ""
  property bool retryAdvised: false

  function probeRuntimes() {
    if (runtimeProbe.running) return
    // Graphical sessions often lack interactive-shell PATH (mise, nvm).
    // Prefer command -v, then well-known user shims.
    runtimeProbe.command = ["sh", "-c",
      'for c in node bun; do command -v "$c" 2>/dev/null; done; '
      + 'for p in "$HOME/.local/share/mise/shims/node" "$HOME/.local/share/mise/shims/bun" '
      + '"$HOME/.local/bin/node" "$HOME/.local/bin/bun"; do '
      + '[ -x "$p" ] && printf "%s\\n" "$p"; done']
    runtimeProbe.running = true
  }

  function applyRuntimeProbe(output) {
    var runtime = ""
    var lines = String(output || "").split("\n")
    for (var i = 0; i < lines.length; i++) {
      var line = String(lines[i]).trim()
      if (line === "") continue
      var name = line.split("/").pop()
      if (name === "node" || name === "bun") {
        runtime = line
        break
      }
    }
    var wasEmpty = root.chosenRuntime === ""
    root.chosenRuntime = runtime
    root.runtimeChecked = true
    if (runtime !== "" && (wasEmpty || !updateProcess.running))
      root.runUpdate("normal")
  }

  function runUpdate(kind) {
    if (!root.runtimeChecked) {
      root.probeRuntimes()
      root.pendingKind = kind
      return
    }
    if (root.chosenRuntime === "" || root.collector === "") return
    if (updateProcess.running) {
      if (kind === "force" || root.pendingKind === "") root.pendingKind = kind
      return
    }
    var args = [root.chosenRuntime, root.collector, "--write"]
    if (kind === "force") args.push("--force")
    else if (kind === "limits") args.push("--limits-only")
    updateProcess.command = args
    updateProcess.running = true
  }

  function applyCollectorOutput(text) {
    var raw = String(text || "")
    if (raw.length > root.maxStdoutChars) {
      root.retryAdvised = false
      return
    }
    try {
      var parsed = JSON.parse(raw)
      root.retryAdvised = !!(parsed && parsed.retryAdvised === true)
    } catch (e) {
      root.retryAdvised = false
    }
    if (root.retryAdvised) retryTimer.restart()
    else retryTimer.stop()
  }

  Component.onCompleted: root.probeRuntimes()

  Timer {
    interval: root.refreshIntervalSec * 1000
    running: root.chosenRuntime !== ""
    repeat: true
    onTriggered: root.runUpdate("normal")
  }

  Timer {
    id: retryTimer
    interval: root.retryIntervalMs
    repeat: false
    onTriggered: root.runUpdate("limits")
  }

  Process {
    id: runtimeProbe
    running: false
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.applyRuntimeProbe(text)
    }
  }

  Process {
    id: updateProcess
    running: false
    onExited: {
      if (root.pendingKind !== "") {
        var kind = root.pendingKind
        root.pendingKind = ""
        root.runUpdate(kind)
      }
    }
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.applyCollectorOutput(text)
    }
    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: if (text.trim() !== "") console.warn("vt.grok-usage", text.trim())
    }
  }

  IpcHandler {
    target: "vt.grok-usage"
    function refresh(): string { root.runUpdate("force"); return "ok" }
  }
}

import AppKit
import Foundation
import os.log

private let log = Logger(subsystem: "app.alp.Alp.pinentry", category: "Pinentry")

// Native Assuan-speaking pinentry for gpg-agent. gpg-agent invokes us as
// a child process and drives the Assuan protocol over stdin/stdout. We
// pop a Cocoa secure-text-field prompt for GETPIN and a yes/no alert for
// CONFIRM. Everything else (SETxxx, OPTION, GETINFO) is acknowledged
// without state change beyond updating our prompt strings.
//
// Protocol reference: <https://www.gnupg.org/documentation/manuals/assuan/Server-responses.html>
// and pinentry's `doc/pinentry.texi` in the gnupg-pinentry source tree.

// The Assuan codec, PinentryState, and applySetCommand live in Assuan.swift so
// the test target can compile them — top-level code in main.swift cannot be.

// MARK: – I/O helpers

private let stdoutHandle = FileHandle.standardOutput
private let stdinHandle = FileHandle.standardInput

/// Writes raw bytes to gpg-agent over stdout, straight from the caller's
/// buffer (no intermediate copy, so a passphrase buffer can be zeroed right
/// after). Returns false when the pipe is gone — the agent closed the
/// connection because the operation was cancelled, timed out, or already had
/// what it needed. POSIX write never raises, unlike the deprecated
/// `FileHandle.write(_:)` whose EPIPE exception aborts the process.
@discardableResult
private func writeRaw(_ bytes: [UInt8]) -> Bool {
    bytes.withUnsafeBytes { buf in
        guard let base = buf.baseAddress else { return true }
        var offset = 0
        while offset < buf.count {
            let n = write(STDOUT_FILENO, base + offset, buf.count - offset)
            if n < 0 {
                if errno == EINTR { continue }
                return false
            }
            offset += n
        }
        return true
    }
}

private func send(_ line: String) {
    let bytes = Array((line + "\n").utf8)
    // Nothing left to talk to once the agent pipe is closed — exit cleanly
    // rather than crash on the next write.
    if !writeRaw(bytes) {
        exit(EXIT_FAILURE)
    }
}

private func sendOK(_ comment: String? = nil) {
    if let comment, !comment.isEmpty {
        send("OK \(comment)")
    } else {
        send("OK")
    }
}

private func sendErr(_ code: Int, _ message: String) {
    send("ERR \(code) \(message)")
}

/// Persistent framing state. stdin can deliver several lines per read, so
/// leftovers must survive between calls.
private nonisolated(unsafe) var lineReader = AssuanLineReader()

/// Reads one line from stdin. Returns nil on EOF once drained.
private func readAssuanLine() -> AssuanLineReader.Line? {
    while true {
        if let line = lineReader.next() {
            return line
        }
        let chunk = stdinHandle.availableData
        if chunk.isEmpty {
            return lineReader.finish()
        }
        lineReader.append(chunk)
    }
}

// MARK: – Cocoa prompts (must run on main)

@MainActor
private enum Prompt {
    /// Returns the entered passphrase, or nil when the user cancelled.
    /// When `state.repeatPrompt` is non-nil, the dialog shows a second
    /// secure field and only returns once both fields hold the same
    /// value; mismatches re-prompt inline with `repeatError`.
    static func passphrase(state: PinentryState) -> String? {
        var error = state.error
        while true {
            let alert = NSAlert()
            alert.alertStyle = .informational
            alert.messageText = state.title
            alert.informativeText = errorPrefixed(state.description, error: error)
            alert.addButton(withTitle: state.okLabel)
            alert.addButton(withTitle: state.cancelLabel)

            let primary = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 280, height: 22))
            primary.placeholderString = state.prompt
            let confirm: NSSecureTextField?
            if let repeatLabel = state.repeatPrompt {
                let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 280, height: 22))
                field.placeholderString = repeatLabel
                confirm = field
                // Stack the two fields vertically inside a container so
                // we can present both in the alert's accessoryView slot.
                let stack = NSStackView(views: [primary, field])
                stack.orientation = .vertical
                stack.alignment = .leading
                stack.spacing = 8
                stack.translatesAutoresizingMaskIntoConstraints = false
                stack.frame = NSRect(x: 0, y: 0, width: 280, height: 56)
                alert.accessoryView = stack
            } else {
                confirm = nil
                alert.accessoryView = primary
            }
            alert.window.initialFirstResponder = primary

            bringToFront()
            let response = alert.runModal()
            guard response == .alertFirstButtonReturn else { return nil }

            let value = primary.stringValue
            if let confirm {
                guard value == confirm.stringValue else {
                    // Surface gpg-agent's mismatch message if we got
                    // one, else a sensible English fallback.
                    error = state.repeatError ?? "Passphrases do not match. Try again."
                    continue
                }
            }
            return value
        }
    }

    /// Returns true on Yes, false on No / Cancel.
    static func confirm(state: PinentryState, oneButton: Bool) -> Bool {
        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.messageText = state.title
        alert.informativeText = errorPrefixed(state.description, error: state.error)
        alert.addButton(withTitle: state.okLabel)
        if !oneButton {
            alert.addButton(withTitle: state.cancelLabel)
        }
        bringToFront()
        return alert.runModal() == .alertFirstButtonReturn
    }

    static func message(state: PinentryState) {
        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.messageText = state.title
        alert.informativeText = state.description
        alert.addButton(withTitle: state.okLabel)
        bringToFront()
        _ = alert.runModal()
    }

    private static func errorPrefixed(_ description: String, error: String?) -> String {
        guard let error, !error.isEmpty else { return description }
        return "⚠️ \(error)\n\n\(description)"
    }

    private static func bringToFront() {
        NSApp.activate(ignoringOtherApps: true)
    }
}

// MARK: – Main loop

private func runAssuanLoop() {
    var state = PinentryState()

    sendOK("Pleased to meet you, please come in")

    while let item = readAssuanLine() {
        guard case let .text(raw) = item else {
            // GPG_ERR_ASS_SYNTAX
            sendErr(83_886_343, "Line too long") // GPG_ERR_SOURCE_PINENTRY<<24 | GPG_ERR_ASS_LINE_TOO_LONG (263)
            continue
        }
        let line = raw.trimmingCharacters(in: .whitespaces)
        if line.isEmpty || line.hasPrefix("#") {
            continue
        }

        let parts = line.split(separator: " ", maxSplits: 1).map(String.init)
        let command = parts[0].uppercased()
        let argument = parts.count > 1 ? Assuan.decode(parts[1]) : ""

        switch command {
        case "BYE":
            sendOK("closing connection")
            DispatchQueue.main.async { NSApp.terminate(nil) }
            return

        case "RESET", "STOP":
            state = PinentryState()
            sendOK()

        case "OPTION":
            // ttytype, lc-ctype, default-* — none affect our Cocoa UI.
            sendOK()

        case "GETINFO":
            switch argument {
            case "version": send("D 1.0.0+alp")
            case "pid": send("D \(getpid())")
            case "flavor": send("D alp")
            default: break
            }
            sendOK()

        case let cmd where cmd.hasPrefix("SET"):
            applySetCommand(cmd, argument: argument, state: &state)
            sendOK()

        case "GETPIN":
            let snapshot = state
            var pin: String?
            DispatchQueue.main.sync { pin = Prompt.passphrase(state: snapshot) }
            if let pin {
                // Tell gpg-agent the confirmation field was filled so it does
                // not ask again. Passphrase lines are zeroed after writing;
                // best effort only, since the String from NSSecureTextField
                // and AppKit's own copies stay out of our reach.
                if snapshot.repeatPrompt != nil {
                    send("S PIN_REPEATED")
                }
                var lines = Assuan.dataLines(for: pin)
                var wrote = true
                for i in lines.indices {
                    wrote = wrote && writeRaw(lines[i])
                    lines[i].withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) }
                }
                guard wrote else { exit(EXIT_FAILURE) }
                sendOK()
            } else {
                sendErr(83_886_179, "Operation cancelled")
            }
            // Drop per-prompt state so a subsequent GETPIN does not
            // inherit a SETREPEAT request from the previous call.
            state.error = nil
            state.repeatPrompt = nil
            state.repeatError = nil

        case "CONFIRM":
            let oneButton = argument.contains("--one-button")
            let snapshot = state
            var ok = false
            DispatchQueue.main.sync { ok = Prompt.confirm(state: snapshot, oneButton: oneButton) }
            if ok {
                sendOK()
            } else {
                sendErr(83_886_194, "Not confirmed")
            }
            state.error = nil

        case "MESSAGE":
            let snapshot = state
            DispatchQueue.main.sync { Prompt.message(state: snapshot) }
            sendOK()

        case "NOP":
            sendOK()

        default:
            // Unknown commands get a soft error so gpg-agent can fall
            // back without aborting the whole flow.
            sendErr(83_886_184, "Unknown command \(command)")
        }
    }
    // EOF: gpg-agent closed stdin without sending BYE.
    DispatchQueue.main.async { NSApp.terminate(nil) }
}

// MARK: – Entry point

/// gpg-agent launches us with no main menu, so the standard editing key
/// equivalents (⌘X/⌘C/⌘V/⌘A) are never routed to the passphrase field's
/// editor — pasting a passphrase from a password manager silently fails.
/// Install a minimal Edit menu so those shortcuts reach the first responder
/// during the modal prompt. Cut/Copy stay harmless: NSSecureTextField's
/// field editor refuses to copy or cut its contents.
@MainActor
private func installEditMenu() {
    let mainMenu = NSMenu()
    let editItem = NSMenuItem()
    mainMenu.addItem(editItem)

    let editMenu = NSMenu(title: "Edit")
    editItem.submenu = editMenu
    editMenu.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
    editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
    editMenu.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
    editMenu.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")

    NSApp.mainMenu = mainMenu
}

// A broken pipe to gpg-agent must surface as a recoverable write error, never
// a SIGPIPE that kills us mid-prompt.
signal(SIGPIPE, SIG_IGN)
NSApplication.shared.setActivationPolicy(.accessory)
installEditMenu()
DispatchQueue.global(qos: .userInitiated).async {
    runAssuanLoop()
}

NSApplication.shared.run()

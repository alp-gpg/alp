import Foundation

// Pure Assuan protocol logic, kept out of main.swift so it can be compiled into
// the test target — top-level code in main.swift cannot be. Nothing here touches
// AppKit, stdin/stdout, or process state; the I/O loop lives in main.swift.

// MARK: – Assuan codec

/// Assuan command lines are ASCII; values within them are %-encoded so
/// CR / LF / `%` survive the line-oriented protocol.
enum Assuan {
    static func decode(_ s: String) -> String {
        // Decode at the *byte* level then interpret the result as UTF-8 once.
        // A multi-byte sequence like `%C3%A9` is two %-escapes that together
        // form one scalar (é); decoding each escape straight to a Unicode
        // scalar would instead yield "Ã©".
        let utf8 = Array(s.utf8)
        var bytes: [UInt8] = []
        bytes.reserveCapacity(utf8.count)
        var i = 0
        while i < utf8.count {
            if utf8[i] == 0x25, i + 2 < utf8.count, // '%'
               let hi = hexDigit(utf8[i + 1]), let lo = hexDigit(utf8[i + 2])
            {
                bytes.append(hi << 4 | lo)
                i += 3
            } else {
                bytes.append(utf8[i])
                i += 1
            }
        }
        return String(bytes: bytes, encoding: .utf8)
            ?? String(bytes: bytes, encoding: .isoLatin1)
            ?? ""
    }

    private static func hexDigit(_ b: UInt8) -> UInt8? {
        switch b {
        case 0x30 ... 0x39: b - 0x30 // 0-9
        case 0x41 ... 0x46: b - 0x41 + 10 // A-F
        case 0x61 ... 0x66: b - 0x61 + 10 // a-f
        default: nil
        }
    }

    static func encode(_ s: String) -> String {
        var out = ""
        out.reserveCapacity(s.count)
        for scalar in s.unicodeScalars {
            switch scalar.value {
            case 0x00, 0x25, 0x0A, 0x0D: // NUL % LF CR
                out.append(String(format: "%%%02X", scalar.value))
            default:
                out.unicodeScalars.append(scalar)
            }
        }
        return out
    }

    /// Encode `s` for Assuan directly into a mutable byte buffer so the
    /// caller can zero it after writing — avoiding a second String copy
    /// of the passphrase lingering on the heap.
    static func encodeToBytes(_ s: String) -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(s.count + 16)
        for scalar in s.unicodeScalars {
            switch scalar.value {
            case 0x00, 0x25, 0x0A, 0x0D: // NUL % LF CR
                let hex = String(format: "%%%02X", scalar.value)
                out.append(contentsOf: hex.utf8)
            default:
                out.append(contentsOf: String(scalar).utf8)
            }
        }
        return out
    }

    /// Assuan lines are limited to 1000 bytes including the LF. Keep each
    /// `D ` line well under that.
    static let maxDataPayload = 900

    /// Split `s` into complete `D <payload>\n` lines, each within the Assuan
    /// line limit. Escapes are never split across lines; gpg-agent
    /// concatenates the payloads. The caller should zero the returned buffers
    /// after writing when `s` is secret.
    static func dataLines(for s: String) -> [[UInt8]] {
        var lines: [[UInt8]] = []
        var current: [UInt8] = []
        func flush() {
            guard !current.isEmpty else { return }
            lines.append(Array("D ".utf8) + current + [0x0A])
            current.removeAll(keepingCapacity: true)
        }
        for scalar in s.unicodeScalars {
            let piece = encodeToBytes(String(scalar))
            if current.count + piece.count > maxDataPayload {
                flush()
            }
            current.append(contentsOf: piece)
        }
        flush()
        return lines.isEmpty ? [Array("D \n".utf8)] : lines
    }
}

// MARK: – Input framing

/// Splits stdin bytes into Assuan lines. Bounded (a peer cannot make us buffer
/// without limit) and lenient: bytes that are not valid UTF-8 are replaced
/// rather than ending the session.
struct AssuanLineReader {
    enum Line: Equatable {
        case text(String)
        case tooLong
    }

    /// Assuan caps lines at 1000 bytes; allow some slack.
    static let maxLineBytes = 2048

    private var buffer = Data()
    private var discarding = false

    mutating func append(_ chunk: Data) {
        buffer.append(chunk)
    }

    private static func lenient(_ bytes: Data) -> String {
        String(bytes: bytes, encoding: .utf8) ?? String(bytes: bytes, encoding: .isoLatin1) ?? ""
    }

    /// The next complete line, or nil when more input is needed.
    mutating func next() -> Line? {
        guard let nl = buffer.firstIndex(of: 0x0A) else {
            if buffer.count > Self.maxLineBytes {
                buffer.removeAll()
                discarding = true
            }
            return nil
        }
        var line = buffer.subdata(in: buffer.startIndex ..< nl)
        buffer.removeSubrange(buffer.startIndex ... nl)
        if discarding || line.count > Self.maxLineBytes {
            discarding = false
            return .tooLong
        }
        if line.last == 0x0D {
            line.removeLast()
        }
        return .text(Self.lenient(line))
    }

    /// Any final line that arrived without a terminating LF, at EOF.
    mutating func finish() -> Line? {
        defer { buffer.removeAll(); discarding = false }
        if discarding { return .tooLong }
        guard !buffer.isEmpty else { return nil }
        return .text(Self.lenient(buffer))
    }
}

// MARK: – Display text

/// Text from SETDESC and friends can carry attacker-controlled data (a UID on
/// the key being unlocked). Drop control characters (keeping LF when allowed)
/// and bidi/format controls that can disguise text, and cap the length.
func sanitizeDisplayText(_ s: String, maxLength: Int, allowNewlines: Bool = false) -> String {
    var out = String.UnicodeScalarView()
    for scalar in s.unicodeScalars {
        if scalar == "\n" {
            if allowNewlines { out.append(scalar) }
            continue
        }
        // ZWJ/ZWNJ (format chars) are needed for emoji and Indic/Persian
        // names; only the bidi controls that can reorder text are dropped.
        if scalar == "\u{200C}" || scalar == "\u{200D}" {
            out.append(scalar)
            continue
        }
        switch scalar.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .surrogate:
            continue
        default:
            out.append(scalar)
        }
    }
    let text = String(out)
    guard text.count > maxLength else { return text }
    return String(text.prefix(maxLength - 1)) + "…"
}

// MARK: – State

/// Mutable session state collected from SET* commands and consumed by
/// GETPIN / CONFIRM. Value type because we copy snapshots onto the main
/// thread for each prompt; the Assuan loop owns the original.
struct PinentryState {
    var title: String = "Alp"
    var description: String = "Enter passphrase"
    var prompt: String = "Passphrase:"
    var error: String?
    var okLabel: String = "OK"
    var cancelLabel: String = "Cancel"
    /// Set when gpg-agent sends SETREPEAT to request a repeat-field
    /// confirmation flow. nil means no repeat required.
    var repeatPrompt: String?
    /// Inline message gpg-agent supplies via SETREPEATERROR (e.g.
    /// "Passphrases don't match"). Shown only when we re-prompt.
    var repeatError: String?
}

/// Pinentry's button labels carry an `_` underscore accelerator (e.g.
/// `_OK`, `_Cancel`) that's meaningless in Cocoa. Strip it for display.
func stripUnderscoreAccelerator(_ s: String) -> String {
    s.replacingOccurrences(of: "_", with: "")
}

/// Apply a SET* Assuan command to the session state. Pulled out of the
/// main dispatch switch so the loop's cyclomatic complexity stays
/// within budget. Unknown SET* commands are silently acknowledged —
/// the matching OK is emitted by the caller.
func applySetCommand(_ command: String, argument: String, state: inout PinentryState) {
    switch command {
    case "SETTITLE":
        let title = sanitizeDisplayText(argument, maxLength: 100)
        state.title = title.isEmpty ? "Alp" : title
    case "SETDESC":
        state.description = sanitizeDisplayText(argument, maxLength: 1500, allowNewlines: true)
    case "SETPROMPT":
        state.prompt = sanitizeDisplayText(argument, maxLength: 100)
    case "SETERROR":
        state.error = sanitizeDisplayText(argument, maxLength: 500, allowNewlines: true)
    case "SETOK":
        state.okLabel = sanitizeDisplayText(stripUnderscoreAccelerator(argument), maxLength: 40)
    case "SETCANCEL":
        state.cancelLabel = sanitizeDisplayText(stripUnderscoreAccelerator(argument), maxLength: 40)
    case "SETREPEAT":
        // gpg-agent uses an empty argument or a localized label like
        // "_Re-enter:". Default to "Confirm:" when blank so users see
        // a meaningful placeholder either way.
        let label = sanitizeDisplayText(argument, maxLength: 100)
        state.repeatPrompt = label.isEmpty ? "Confirm:" : label
    case "SETREPEATERROR":
        let message = sanitizeDisplayText(argument, maxLength: 300)
        state.repeatError = message.isEmpty ? nil : message
    default:
        // SETNOTOK, SETKEYINFO, SETQUALITYBAR, SETQUALITYBAR_TT,
        // SETGENPIN, SETGENPIN_TT, SETTIMEOUT — we don't render quality
        // bars or the generated-pin helper today; ignoring keeps
        // gpg-agent happy.
        break
    }
}

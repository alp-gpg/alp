import Foundation
import MailKit

// MARK: – PGP message types

enum PGPContent {
    /// RFC 3156 multipart/encrypted
    case mime(ciphertext: Data)
    /// Inline PGP (-----BEGIN PGP MESSAGE-----)
    case inline(ciphertext: Data)
    /// Inline clearsign (-----BEGIN PGP SIGNED MESSAGE-----)
    case inlineSigned(signedBody: Data)
    /// PGP/MIME detached signature: multipart/signed
    case mimeSignature(body: Data, signature: Data)
}

// MARK: – Parser

/// Classifies a raw RFC 822 message as PGP/MIME, inline PGP, or neither.
///
/// Everything is decided from the **top-level** entity only: its own header
/// block (unfolded, ended by the earliest blank line) and its own multipart
/// structure. Substring matching over the whole message would let an attacker
/// splice a replayed signed part, or a forged "multipart/signed" mention, into
/// an unrelated message and have it shown as signed. Works on bytes, so the
/// message need not be valid UTF-8.
struct PGPMessageParser {
    static let beginPGPMessage = "-----BEGIN PGP MESSAGE-----"
    static let endPGPMessage = "-----END PGP MESSAGE-----"
    static let beginPGPSigned = "-----BEGIN PGP SIGNED MESSAGE-----"
    static let beginPGPSignature = "-----BEGIN PGP SIGNATURE-----"
    static let endPGPSignature = "-----END PGP SIGNATURE-----"

    /// Parse raw RFC 822 message data and return detected PGP content, if any.
    func parse(_ messageData: Data) -> PGPContent? {
        let bytes = [UInt8](messageData)
        guard !bytes.isEmpty, let top = Entity(bytes, from: 0, to: bytes.count) else { return nil }

        switch top.mediaType {
        case "multipart/encrypted":
            return parseEncrypted(top, bytes)
        case "multipart/signed":
            return parseSigned(top, bytes)
        case "text/plain":
            return parseInline(top, bytes)
        default:
            return nil
        }
    }

    // MARK: – PGP/MIME

    /// RFC 3156 §4: exactly two parts — application/pgp-encrypted, then the
    /// application/octet-stream ciphertext.
    private func parseEncrypted(_ top: Entity, _ bytes: [UInt8]) -> PGPContent? {
        guard top.params["protocol"]?.lowercased() == "application/pgp-encrypted",
              let parts = top.parts(in: bytes), parts.count == 2,
              let version = Entity(bytes, from: parts[0].lowerBound, to: parts[0].upperBound),
              version.mediaType == "application/pgp-encrypted",
              let cipher = Entity(bytes, from: parts[1].lowerBound, to: parts[1].upperBound),
              cipher.mediaType == "application/octet-stream"
        else { return nil }
        let body = Self.trimmed(bytes, cipher.bodyStart ..< parts[1].upperBound)
        return body.isEmpty ? nil : .mime(ciphertext: Data(bytes[body]))
    }

    /// Every bare LF becomes CRLF; existing CRLFs and lone CRs stay as they are.
    static func canonicalCRLF(_ bytes: ArraySlice<UInt8>) -> Data {
        var out = Data(capacity: bytes.count + bytes.count / 32)
        var previous: UInt8 = 0
        for byte in bytes {
            if byte == 0x0A, previous != 0x0D { out.append(0x0D) }
            out.append(byte)
            previous = byte
        }
        return out
    }

    /// RFC 3156 §5: exactly two parts — the signed entity, then the detached
    /// signature. The signed part is returned byte-for-byte (headers, body and
    /// exact CRLFs, minus the CRLF belonging to the closing delimiter): any
    /// stripping, trimming or String round-tripping changes the hashed bytes
    /// and makes genuinely valid signatures (Thunderbird, GnuPG, Proton) read
    /// as "Invalid signature". The one change is canonical line endings
    /// (§5, "converted to its canonical form"): Mail hands the extension
    /// messages with LF line endings, and the signature covers CRLF.
    private func parseSigned(_ top: Entity, _ bytes: [UInt8]) -> PGPContent? {
        guard top.params["protocol"]?.lowercased() == "application/pgp-signature",
              let parts = top.parts(in: bytes), parts.count == 2,
              let sigPart = Entity(bytes, from: parts[1].lowerBound, to: parts[1].upperBound),
              sigPart.mediaType == "application/pgp-signature"
        else { return nil }
        let sigBody = Self.trimmed(bytes, sigPart.bodyStart ..< parts[1].upperBound)
        guard Data(bytes[sigBody]).starts(with: Data(Self.beginPGPSignature.utf8)),
              let sig = Self.armorBlock(Data(bytes[sigBody]), begin: Self.beginPGPSignature, end: Self.endPGPSignature)
        else { return nil }
        return .mimeSignature(body: Self.canonicalCRLF(bytes[parts[0]]), signature: sig)
    }

    // MARK: – Inline PGP

    /// Inline PGP is only recognized in a single-part text/plain body that
    /// *begins* with the armor. A plain email that merely quotes
    /// "-----BEGIN PGP MESSAGE-----" (a tutorial, a forwarded thread) must not
    /// be treated as encrypted: that would run gpg, possibly pop pinentry, and
    /// show an error banner on perfectly readable mail (§3.3). A clearsigned
    /// body must be one clearsign block with only whitespace around it.
    private func parseInline(_ top: Entity, _ bytes: [UInt8]) -> PGPContent? {
        let range = Self.trimmed(bytes, top.bodyStart ..< bytes.count)
        let body = Data(bytes[range])
        if body.starts(with: Data(Self.beginPGPMessage.utf8)) {
            return Self.armorBlock(body, begin: Self.beginPGPMessage, end: Self.endPGPMessage)
                .map { .inline(ciphertext: $0) }
        }
        if body.starts(with: Data(Self.beginPGPSigned.utf8)) {
            let text = String(data: body, encoding: .utf8) ?? String(data: body, encoding: .isoLatin1) ?? ""
            guard Self.isSingleClearsignBlock(text) else { return nil }
            return .inlineSigned(signedBody: body)
        }
        return nil
    }

    /// True when `text` (already trimmed) is exactly one clearsigned block:
    /// its only armor lines are the BEGIN SIGNED MESSAGE first line, one BEGIN
    /// SIGNATURE and the END SIGNATURE last line. gpg verifies the first valid
    /// signature it finds and ignores everything else, so any extra text or
    /// armor (including a forged first line that merely starts with the
    /// marker) would ride along under a "valid" badge. Dash-escaped quoted
    /// armor ("- -----BEGIN …") is fine.
    static func isSingleClearsignBlock(_ text: String) -> Bool {
        // \.isNewline: in Swift "\r\n" is one Character, so splitting on "\n"
        // alone would never split CRLF text.
        let lines = text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
        let armor = lines.filter { $0.hasPrefix("-----BEGIN PGP") || $0.hasPrefix("-----END PGP") }
        return lines.first == beginPGPSigned[...] && lines.last == endPGPSignature[...]
            && armor == [beginPGPSigned[...], beginPGPSignature[...], endPGPSignature[...]]
    }

    // MARK: – Byte helpers

    /// `range` shrunk to exclude leading/trailing ASCII whitespace.
    private static func trimmed(_ bytes: [UInt8], _ range: Range<Int>) -> Range<Int> {
        var lo = range.lowerBound, hi = range.upperBound
        func isSpace(_ b: UInt8) -> Bool { b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D }
        while lo < hi, isSpace(bytes[lo]) { lo += 1 }
        while hi > lo, isSpace(bytes[hi - 1]) { hi -= 1 }
        return lo ..< hi
    }

    /// First `begin`…`end` armor block, verbatim, including both marker lines.
    private static func armorBlock(_ data: Data, begin: String, end: String) -> Data? {
        guard let s = data.range(of: Data(begin.utf8)),
              let e = data.range(of: Data(end.utf8), in: s.upperBound ..< data.endIndex) else { return nil }
        return data.subdata(in: s.lowerBound ..< e.upperBound)
    }
}

/// One MIME entity: its unfolded header block and where its body starts.
private struct Entity {
    /// Lowercased `type/subtype`; text/plain when no Content-Type is present.
    let mediaType: String
    /// Content-Type parameters, keys lowercased, quotes removed.
    let params: [String: String]
    let bodyStart: Int
    let end: Int

    /// nil when the header block is malformed or carries conflicting
    /// Content-Type headers (a parser differential Mail may resolve differently).
    init?(_ bytes: [UInt8], from: Int, to: Int) {
        var pos = from
        var contentTypes: [String] = []
        var current: (name: String, value: String)?
        var bodyStart = to
        func flush() {
            if let current, current.name == "content-type" { contentTypes.append(current.value) }
            current = nil
        }
        while pos < to {
            var lineEnd = pos
            while lineEnd < to, bytes[lineEnd] != 0x0A { lineEnd += 1 }
            let contentEnd = lineEnd > pos && bytes[lineEnd - 1] == 0x0D ? lineEnd - 1 : lineEnd
            let line = String(bytes: bytes[pos ..< contentEnd], encoding: .isoLatin1) ?? ""
            if contentEnd == pos { // earliest blank line ends the headers
                bodyStart = min(lineEnd + 1, to)
                break
            }
            if bytes[pos] == 0x20 || bytes[pos] == 0x09 {
                guard current != nil else { return nil }
                current?.value += " " + line.trimmingCharacters(in: .whitespaces)
            } else if let colon = line.firstIndex(of: ":"), colon != line.startIndex,
                      line[..<colon].allSatisfy({ $0.isASCII && $0 > " " })
            {
                flush()
                current = (line[..<colon].lowercased(), String(line[line.index(after: colon)...]))
            } else if pos == from {
                bodyStart = from // no header block: the message is all body
                break
            } else {
                return nil
            }
            pos = lineEnd + 1
        }
        flush()
        guard contentTypes.count <= 1,
              let parsed = Self.parseContentType(contentTypes.first ?? "text/plain") else { return nil }
        mediaType = parsed.mediaType
        params = parsed.params
        self.bodyStart = bodyStart
        end = to
    }

    /// Body ranges of a multipart entity, exactly as delimited by `--boundary`
    /// lines of THIS entity. Preamble and epilogue are ignored; a missing
    /// closing delimiter yields nil.
    func parts(in bytes: [UInt8]) -> [Range<Int>]? {
        // Printable ASCII only (RFC 2046): Mail does not split at a non-ASCII
        // boundary and shows the raw body under the verdict.
        guard let boundary = params["boundary"], !boundary.isEmpty,
              boundary.unicodeScalars.allSatisfy({ (0x20 ... 0x7E).contains($0.value) }) else { return nil }
        let delim = [UInt8]("--".utf8) + boundary.unicodeScalars.map { UInt8(truncatingIfNeeded: $0.value) }
        var result: [Range<Int>] = []
        var partStart: Int?
        var pos = bodyStart
        while pos < end {
            var lineEnd = pos
            while lineEnd < end, bytes[lineEnd] != 0x0A { lineEnd += 1 }
            let line = bytes[pos ..< lineEnd]
            if line.starts(with: delim) {
                let rest = line.dropFirst(delim.count)
                let closing = rest.starts(with: [0x2D, 0x2D])
                let tail = closing ? rest.dropFirst(2) : rest
                // Exact match, as Mail does. RFC 2046 allows trailing
                // whitespace, but Mail then shows the raw body (preamble
                // and epilogue included) under Alp's "Signed" verdict.
                if tail.allSatisfy({ $0 == 0x0D }) {
                    if let start = partStart {
                        // The EOL before a delimiter belongs to the delimiter.
                        var partEnd = pos
                        if partEnd > start, bytes[partEnd - 1] == 0x0A { partEnd -= 1 }
                        if partEnd > start, bytes[partEnd - 1] == 0x0D { partEnd -= 1 }
                        result.append(start ..< max(start, partEnd))
                    }
                    if closing { return result }
                    partStart = min(lineEnd + 1, end)
                }
            }
            pos = lineEnd + 1
        }
        return nil
    }

    /// nil when a parameter repeats or `boundary`/`protocol` uses RFC 2231
    /// syntax: other MIME parsers (Mail's) may resolve those differently, and a
    /// parser differential on the boundary is a signature-spoofing primitive.
    private static func parseContentType(_ value: String) -> (mediaType: String, params: [String: String])? {
        var segments: [String] = []
        var cur = ""
        var quoted = false
        var escaped = false
        for ch in value {
            if escaped { cur.append(ch); escaped = false; continue }
            if quoted, ch == "\\" { cur.append(ch); escaped = true; continue }
            if ch == "\"" { quoted.toggle() }
            if ch == ";", !quoted { segments.append(cur); cur = ""; continue }
            cur.append(ch)
        }
        segments.append(cur)
        var params: [String: String] = [:]
        for seg in segments.dropFirst() {
            guard let eq = seg.firstIndex(of: "=") else { continue }
            let key = seg[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
            var val = seg[seg.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            if val.count >= 2, val.hasPrefix("\""), val.hasSuffix("\"") {
                val = String(val.dropFirst().dropLast()).replacingOccurrences(of: "\\\"", with: "\"")
            }
            guard params[key] == nil, !key.hasPrefix("boundary*"), !key.hasPrefix("protocol*") else { return nil }
            // Quoted-pair escapes other than \" are left literal here but
            // unescaped by RFC-compliant parsers: refuse rather than disagree.
            if key == "boundary" || key == "protocol", val.contains("\\") { return nil }
            params[key] = val
        }
        return (segments[0].trimmingCharacters(in: .whitespaces).lowercased(), params)
    }
}

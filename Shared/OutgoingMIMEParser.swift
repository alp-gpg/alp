import Foundation

/// Splits an outgoing RFC 822 message into its header block and a single-part
/// text body so the body can be replaced with armored PGP for inline mode.
///
/// Returns nil for messages that aren't safe to inline:
///   * No `\r\n\r\n` (or `\n\n`) header/body separator.
///   * Multipart bodies (Content-Type: multipart/*) — attachments would be
///     dropped if we replaced the body wholesale.
///
/// The caller falls back to PGP/MIME when this parser returns nil.
enum OutgoingMIMEParser {
    struct Parsed {
        /// Header block, **without** the trailing CRLF/LF separator. Caller
        /// supplies the new separator after rewriting Content-Type headers.
        let headers: Data
        /// Body bytes after the header separator. UTF-8 encoded plain text.
        let body: Data
    }

    static func split(_ data: Data) -> Parsed? {
        guard let (headerEnd, bodyStart) = findHeaderBoundary(in: data) else {
            return nil
        }
        let headers = data.subdata(in: 0 ..< headerEnd)
        let body = data.subdata(in: bodyStart ..< data.count)

        guard !isMultipart(headers: headers) else { return nil }

        // Only inline a body that is already in a raw, armor-safe encoding. If
        // Mail encoded it quoted-printable or base64, these bytes are NOT the
        // literal text — encrypting them and relabeling "7bit"
        // would ship `caf=C3=A9` (or base64 soup) to the recipient. Fall back
        // to PGP/MIME, which carries the encoded body intact (§5.4).
        guard bodyIsRawText(headers: headers) else { return nil }

        return Parsed(headers: headers, body: body)
    }

    /// Envelope headers that stay on the *outer* PGP/MIME message, plus the
    /// inner MIME entity that actually gets signed or encrypted.
    struct Envelope {
        /// Outer-message headers (To, From, Subject, Date, Message-ID, …)
        /// **without** a trailing separator. The caller emits the new
        /// MIME-Version / multipart Content-Type and the blank line itself.
        let outerHeaders: Data
        /// `Content-*` headers + CRLFCRLF + body: the MIME entity to sign or
        /// encrypt per RFC 3156.
        let contentEntity: Data
    }

    /// Splits a full outgoing RFC 822 message into its routing envelope and its
    /// content entity. Apple requires the bytes returned from `encode` to be a
    /// "full RFC822 message including headers and body" — an envelope-less
    /// wrapper makes Mail abort building an empty recipient set on send. So the
    /// envelope (everything that isn't `MIME-Version`/`Content-*`) rides on the
    /// outer message, while only the content entity (`Content-*` + body) is
    /// signed/encrypted. The original `MIME-Version` is dropped so the rebuilt
    /// outer message carries exactly one. Returns nil when there's no
    /// header/body separator.
    static func splitEnvelope(_ data: Data) -> Envelope? {
        guard let (headerEnd, bodyStart) = findHeaderBoundary(in: data) else { return nil }
        let headerData = data.subdata(in: 0 ..< headerEnd)
        let body = data.subdata(in: bodyStart ..< data.count)
        // Re-emitted in the encoding it was read in: 8-bit Latin-1 headers
        // would otherwise come back double-encoded.
        let encoding: String.Encoding = String(data: headerData, encoding: .utf8) != nil ? .utf8 : .isoLatin1
        guard let text = String(data: headerData, encoding: encoding) else { return nil }

        // From the bytes, not the header text: a one-line header block has no
        // internal line break to look at.
        let separator = detectEOL(in: data)
        var outer: [String] = []
        var content: [String] = []
        // Which bucket the current header (and its folded continuations) lands
        // in. A line starting with whitespace continues the previous header.
        var routingToContent = false
        var droppingMIMEVersion = false
        // Any line break, a lone CR included: Mail may split there, and a
        // Content-Type hidden after it in an unsigned header must be dropped
        // like any other, not ride along in front of verified bytes.
        let breaks: Set<Character> = ["\r\n", "\n", "\r"]
        for line in text.split(omittingEmptySubsequences: false, whereSeparator: breaks.contains).map(String.init) {
            // An empty line here came from a stray CR ("Subject: x\r\r\n"):
            // re-emitted, it would end the header block early and show the
            // headers after it as body text under the verdict.
            if line.allSatisfy({ $0 == " " || $0 == "\t" }) { continue }
            let folded = line.first == " " || line.first == "\t"
            if folded {
                if droppingMIMEVersion {
                    continue
                }
            } else {
                let lower = line.lowercased()
                if lower.hasPrefix("mime-version:") {
                    droppingMIMEVersion = true
                    continue
                }
                droppingMIMEVersion = false
                routingToContent = lower.hasPrefix("content-")
            }
            if routingToContent {
                content.append(line)
            } else {
                outer.append(line)
            }
        }

        // Re-emit with the message's own separator — see detectEOL.
        var entity = content.joined(separator: separator).data(using: encoding) ?? Data()
        entity.append(Data((separator + separator).utf8))
        entity.append(body)
        return Envelope(outerHeaders: outer.joined(separator: separator).data(using: encoding) ?? Data(),
                        contentEntity: entity)
    }

    /// The line terminator of the message's first line — CRLF unless that line
    /// ends with a bare LF. Everything Alp returns from `encode()` is emitted
    /// with this terminator: Mail's outgoing serializer mis-parses a message
    /// whose EOLs differ from the compose bytes and ships it with an
    /// empty/flattened body (macOS 26.5 — verified on the wire; ref
    /// mahaupt/mailgpg, which hit the same and matches EOL). Header EOL wins
    /// for mixed-EOL bytes because the serializer parses headers first.
    /// Messages without any newline default to CRLF (RFC 5322 wire format).
    static func detectEOL(in data: Data) -> String {
        guard let lf = data.firstIndex(of: 0x0A) else { return "\r\n" }
        return lf > data.startIndex && data[data.index(before: lf)] == 0x0D ? "\r\n" : "\n"
    }

    /// Rewrites every line terminator to `eol` and guarantees the result ends
    /// with one. Byte-level — never round-trips through String — so non-UTF-8
    /// bytes survive untouched; only a 0x0D immediately before a 0x0A is
    /// treated as part of a terminator, a lone CR stays in its line.
    static func normalizingEOL(_ data: Data, to eol: String) -> Data {
        let eol = Data(eol.utf8)
        let lines = data.split(separator: 0x0A, omittingEmptySubsequences: false)
            .map { $0.last == 0x0D ? $0.dropLast() : $0 }
        var out = Data(lines.joined(separator: eol))
        if data.last != 0x0A {
            out.append(eol)
        }
        return out
    }

    /// Rebuilds a full RFC 822 message from the envelope of `original` (the
    /// encrypted message as received) and the decrypted MIME `entity` gpg
    /// returned. Mail parses the bytes an extension hands back from decode as
    /// *the* message — its indexer reads sender/recipients/subject out of them
    /// right after send, and a bare entity (no To/From/Subject) makes it abort
    /// on a nil set insert (`-[__NSSetM addObject:]`). So the original
    /// envelope rides on top of the decrypted entity:
    ///   * entity starts with `Content-*` headers → envelope + MIME-Version + entity
    ///   * entity is itself a full message (starts with some other header,
    ///     e.g. legacy encrypters that encrypt the whole message) → unchanged
    ///   * bare text (inline PGP plaintext) → wrapped as text/plain
    static func mergingEnvelope(of original: Data, withEntity entity: Data) -> Data {
        guard let envelope = splitEnvelope(original) else { return entity }
        // Splice with the original message's own EOL — splitEnvelope re-emits
        // outerHeaders with it, so hardcoded CRLF here would produce a
        // mixed-EOL header block for bare-LF messages (see detectEOL).
        let eol = detectEOL(in: original)
        // gpg returns the entity as encrypted: CRLF (RFC 3156) from almost
        // every sender. Mail hands decode LF-only messages, and in a mixed
        // result finds no header/body boundary: the body showed empty.
        let entity = normalizingEOL(entity, to: eol)
        var out = envelope.outerHeaders
        out.append(Data("\(eol)MIME-Version: 1.0\(eol)".utf8))
        if let inner = fullMessageEntity(entity) {
            // A MIME entity, or a whole message from a legacy encrypter. Any
            // From/To/Subject/Reply-To inside it are attacker-controlled and
            // must not reach the envelope — take only Content-* headers + body.
            out.append(inner)
        } else {
            out.append(Data("Content-Type: text/plain; charset=utf-8\(eol)\(eol)".utf8))
            out.append(entity)
        }
        return out
    }

    /// For decrypted bytes that are a whole RFC 822 message (a real header block
    /// containing a Content-Type), its Content-* headers + body; nil for bare
    /// text that merely starts with something like `Note:` or `https://…`.
    private static func fullMessageEntity(_ entity: Data) -> Data? {
        // Every line before the blank line must be a header: prose that merely
        // quotes a `Content-Type:` line is body text, not an envelope.
        guard let (headerEnd, _) = findHeaderBoundary(in: entity),
              let lines = headerLines(entity.prefix(headerEnd)),
              lines.allSatisfy({ $0.firstMatch(of: #/^[!-9;-~]+:/#) != nil }),
              lines.contains(where: { $0.hasPrefix("content-") }), // a CTE alone still makes an entity
              let inner = splitEnvelope(entity) else { return nil }
        return inner.contentEntity
    }

    /// True when the body's Content-Transfer-Encoding is one we can wrap inline
    /// without decoding (7bit/8bit/binary). Absent header defaults to 7bit.
    static func bodyIsRawText(headers: Data) -> Bool {
        guard let lines = headerLines(headers) else { return false }
        let cte = lines.first { $0.hasPrefix("content-transfer-encoding:") }?
            .dropFirst("content-transfer-encoding:".count)
            .trimmingCharacters(in: .whitespaces) ?? "7bit"
        return cte == "7bit" || cte == "8bit" || cte == "binary"
    }

    /// Remove `headerName` (case-insensitive) and any RFC 5322 folded
    /// continuation lines from the header block of an RFC 822 message, leaving
    /// the body bytes untouched. Used to guarantee `Bcc:` never rides inside a
    /// signed or encrypted payload, where every recipient able to read the
    /// result would otherwise see the blind-copy list (§5.5). Only the header
    /// region (before the first blank line) is touched, so a "Bcc:" appearing
    /// in body text is left alone. Returns the input unchanged if no header
    /// boundary is found.
    static func removingHeader(_ headerName: String, from data: Data) -> Data {
        guard let (headerEnd, bodyStart) = findHeaderBoundary(in: data) else { return data }
        let headerData = data.subdata(in: 0 ..< headerEnd)
        let body = data.subdata(in: bodyStart ..< data.count)
        guard let text = String(data: headerData, encoding: .utf8)
            ?? String(data: headerData, encoding: .isoLatin1)
        else { return data }

        let separator = text.contains("\r\n") ? "\r\n" : "\n"
        let prefix = headerName.lowercased() + ":"
        var kept: [String] = []
        var dropping = false
        var droppedAny = false
        for line in text.components(separatedBy: separator) {
            if line.first == " " || line.first == "\t" {
                if dropping {
                    continue
                } // folded continuation of a dropped header
                kept.append(line)
                continue
            }
            dropping = false
            if line.lowercased().hasPrefix(prefix) {
                dropping = true
                droppedAny = true
                continue
            }
            kept.append(line)
        }
        guard droppedAny else { return data } // unchanged → return original bytes

        var out = Data(kept.joined(separator: separator).utf8)
        out.append(Data((separator + separator).utf8))
        out.append(body)
        return out
    }

    /// Header block decoded to trimmed, lowercased lines — the shared scan
    /// `isMultipart` and `bodyIsRawText` both walk. nil when the bytes aren't
    /// decodable as text at all.
    private static func headerLines(_ headers: Data) -> [String]? {
        guard let text = String(data: headers, encoding: .utf8)
            ?? String(data: headers, encoding: .isoLatin1)
        else { return nil }
        var lines: [String] = []
        for line in text.split(whereSeparator: \.isNewline).map(String.init) {
            // RFC 5322 folding: a leading-whitespace line continues the previous header.
            if line.first == " " || line.first == "\t", !lines.isEmpty {
                lines[lines.count - 1] += " " + line.trimmingCharacters(in: .whitespaces).lowercased()
            } else {
                lines.append(line.trimmingCharacters(in: .whitespaces).lowercased())
            }
        }
        return lines
    }

    /// Returns (endOfHeaders, startOfBody) byte indices of the EARLIEST blank
    /// line (CRLF or LF terminated), or nil when there is none. Preferring one
    /// terminator style over an earlier one would let body text land in the
    /// header block.
    static func findHeaderBoundary(in data: Data) -> (Int, Int)? {
        let bytes = [UInt8](data)
        var i = 0
        while i < bytes.count {
            guard bytes[i] == 0x0A else { i += 1; continue }
            let headerEnd = i > 0 && bytes[i - 1] == 0x0D ? i - 1 : i
            if i + 1 < bytes.count, bytes[i + 1] == 0x0A { return (headerEnd, i + 2) }
            if i + 2 < bytes.count, bytes[i + 1] == 0x0D, bytes[i + 2] == 0x0A { return (headerEnd, i + 3) }
            i += 1
        }
        return nil
    }

    /// Case-insensitive check for a `Content-Type: multipart/*` header in the
    /// header block. Matches across CRLF or LF folded headers.
    static func isMultipart(headers: Data) -> Bool {
        guard let lines = headerLines(headers) else { return false }
        return lines.contains { $0.hasPrefix("content-type:") && $0.contains("multipart/") }
    }

    /// Removes any existing `Content-Type` and `Content-Transfer-Encoding`
    /// headers from the header block and appends the inline-PGP defaults
    /// (`text/plain; charset=utf-8`, `7bit`). The caller is responsible for
    /// adding the trailing CRLFCRLF separator before the new body.
    static func rewriteContentTypeHeaders(in headers: Data, eol: String) -> Data {
        let rawText: String
        if let utf8 = String(data: headers, encoding: .utf8) {
            rawText = utf8
        } else if let latin = String(data: headers, encoding: .isoLatin1) {
            rawText = latin
        } else {
            return headers
        }

        // Split on whatever the input uses; re-emit with the message's `eol`.
        let lines = rawText.components(separatedBy: rawText.contains("\r\n") ? "\r\n" : "\n")

        var keptLines: [String] = []
        keptLines.reserveCapacity(lines.count)
        var skippingFolded = false
        var originalContentType = ""
        var isContentType = false
        for line in lines {
            // RFC 5322 folded continuation lines start with whitespace; they
            // belong to the previous header. Drop them when we drop the header.
            if line.first == " " || line.first == "\t" {
                if skippingFolded {
                    if isContentType { originalContentType += " " + line }
                    continue
                }
                keptLines.append(line)
                continue
            }
            skippingFolded = false
            isContentType = false

            let lower = line.lowercased()
            if lower.hasPrefix("content-type:")
                || lower.hasPrefix("content-transfer-encoding:")
            {
                skippingFolded = true
                isContentType = lower.hasPrefix("content-type:")
                if isContentType { originalContentType = line }
                continue
            }
            keptLines.append(line)
        }

        // The body bytes are kept as-is, so keep the original charset label too.
        let charset = originalContentType.firstMatch(of: #/(?i)charset\s*=\s*"?([^";\s]+)/#)
            .map { String($0.1) } ?? "utf-8"
        keptLines.append("Content-Type: text/plain; charset=\(charset)")
        keptLines.append("Content-Transfer-Encoding: 7bit")
        return Data(keptLines.joined(separator: eol).utf8)
    }
}
